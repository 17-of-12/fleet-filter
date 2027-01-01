#!/usr/bin/env python3
"""Every rule `bin/export-public.py` applies to a published file, as a packet product (friction 218).

Why this exists (friction item 218)
-----------------------------------
The entry was filed from PR #198. Its stage-1 reviewer hashed the published `with/policy.toml` and
`without/policy.toml` (`46a0609e`, `7c9178ed`), compared them with the two digests the pull request's
own evidence record cites (`fa0e844a`, `ced52e85`), found they did not match, and could not tell a
rewrite from a tampered file - so it filed "possible post-run alteration", returned FAIL, and the
verifier had to reconstruct the export's rewrite offline to reproduce the cited digests byte-exactly.
Every number in that review was right and the conclusion was wrong, which is the same cost
friction item 119 recorded for one file and friction item 92 for rewritten literals inside a `.py`: the
packet contained the pull request but not the rule that turns a private file into a published one.

The packet answers the identical question for version pins. `checksums.txt` (friction item 9) exists
because "what does the registry say this pin hashes to" was answerable only by leaving the packet, and
the first two attempts at it failed on an HTTP 403 nothing had documented. This file is that rationale
applied to the other thing a packet gets asked to hash: not the registry's checksum for a dependency,
but the exporter's rewrite table for every published body.

What this answers, and from where
---------------------------------
Given a review packet (the directory `bin/review-packet.sh` builds) and a private checkout, this prints:

* every row of `REWRITES` - the patterns and their replacements, in the order the exporter applies them,
  spelled exactly as `bin/export-public.py --out <dir> --dry-run` spells them;
* every row of `RENAMES` - the paths the export publishes under a different name, which is the other way
  a published path stops matching a private one (friction item 141 got those rows into `published.txt`;
  they belong beside the rewrites too, because a reader holding one table asks for the other);
* and which copy of the exporter the table was read from - the one at the private commit this packet's
  export was built from, or the working tree when no commit can be named.

The commit matters (friction item 102: PR 122's packet named a commit made 51 minutes after the export
as "the exported commit"). The commit comes from `bin/private-commits.py:resolve_exported()` - the same
call `bin/review-packet.sh` makes to write the `# exported commit ...` line in `commits.txt` - and the
table is read out of `bin/export-public.py` **at that commit**, not off the disk, because the table that
produced a published tree is a property of that commit. That file is not itself published (`EXCLUDED`
names it), so the public clone holds no copy and the private repository is the only source.

`published.txt` states the rule in prose and names this file; this file is the table. Nothing is
retyped - the rows come from the module, which is the only way they stay true when the table moves.

Usage
-----
    export-rewrites.py --packet tmp/review-198                     # writes tmp/review-198/rewrites.txt
    export-rewrites.py --packet tmp/review-198 --out -             # the same report on stdout
    export-rewrites.py --packet tmp/review-198 --repo /repo        # a checkout other than this script's

Exit codes - two, and both are answers (friction item 33's rule that "I could not look" must never
silently read as "it is fine"):

    0  the table was read and written
    2  no table could be read: no packet, and no readable, importable `bin/export-public.py` in `--repo`

There is deliberately no "finding" exit code. A rewrite table is a fact about an export, not a verdict
on it: nothing here can be mismatched the way a lockfile checksum can, and inventing a red state for a
table would make the real red states (friction 92's rewritten literals, friction 119's moved HEAD)
indistinguishable from a rule set that simply grew.
"""

import argparse
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

EXIT_OK, EXIT_CANNOT_ANSWER = 0, 2

# The file whose tables this reports, named once, here, for the same reason
# `bin/private-commits.py:export_rules()` names it once instead of listing the tables by hand: the
# answer and the tool that applies it must not be able to disagree (friction item 12).
EXPORTER = "bin/export-public.py"

# The two row formats, each taken from the place that already prints that table, so a reviewer who
# checks the packet against the tool finds the same bytes: `bin/export-public.py:1382` prints rewrite
# rows as `  {pattern}  ->  {repl}`, and `bin/review-packet.sh` prints rename pairs as `  <old> ->
# <new>` (friction item 141). A third spelling of either would be a third thing to keep in sync.
ROW = "  %s  ->  %s"
RENAME_ROW = "  %s -> %s"


def git_output(repo, *args):
    """git's stdout bytes for `args` in `repo`, or None when git refuses - no git, no repo, no object.

    Every git question here is "can this be read, yes or no", so a failure is an answer rather than an
    exception - the shape `bin/review-packet.sh:git_probe` and `bin/private-commits.py:git` both use.
    Bytes rather than text because the caller hashes them: decoding with `errors="replace"` and
    re-encoding is not byte-exact, and a hash of a re-encoded copy is not the hash of the file.
    """
    try:
        done = subprocess.run(["git", "-C", str(repo), *args], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)
    except OSError:
        return None
    return None if done.returncode != 0 else done.stdout


def read_bytes(path):
    """The bytes at `path`, or b'' when they cannot be read (a file that stopped existing mid-run).

    Hashing the source is the difference between *naming* a source and being able to prove which copy was
    read, which is what the header's `# source sha256:` line is for.
    """
    try:
        with open(path, "rb") as handle:
            return handle.read()
    except OSError:
        return b""


def load_module(source):
    """The module `source` (a (path, bytes) pair) holds, or None when it will not import.

    Importing beats parsing: the tables are module constants, and a copy of `REWRITES` kept beside the
    script that prints it is the second copy friction item 12 keeps filing. `bin/export-public.py`'s CLI
    sits behind `if __name__ == "__main__"`, so importing reads tables rather than running an export. A
    module without both tables is treated as unloadable, the way `export_rules()` refuses a module
    without `published_name`: half a table is not a partial answer, it is a wrong one.

    The file is left open to the process for the import and unlinked afterwards when this script made it,
    so a run leaves no copies behind in TMPDIR for the next one to find.
    """
    path, content, temporary = source
    if not path or content is None:
        return None
    module = None
    try:
        spec = importlib.util.spec_from_file_location("ff_export_public_for_rewrites", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    except Exception:  # noqa - an unloadable copy is an answer, and the caller tries the next one
        module = None
    if temporary:
        try:
            os.unlink(path)
        except OSError:
            pass
    if module is None or not (hasattr(module, "REWRITES") and hasattr(module, "RENAMES")):
        return None
    return module


def load_bin_module(filename, repo):
    """A sibling script from `repo`/bin as a module, or None when it is not there to be loaded.

    The seam `bin/review-packet.sh:load_bin_module` and `bin/private-commits.py:export_rules()` use.
    `repo` is honoured rather than this file's own directory so a caller pointing at a checkout
    (friction item 169) gets that checkout's scripts, which is what `--repo` means everywhere else here.
    """
    path = os.path.join(repo, "bin", filename)
    if not os.path.isfile(path):
        return None
    key = "fleet_filter_export_rewrites_" + filename.replace(".py", "").replace("-", "_")
    if key in sys.modules:
        return sys.modules[key]
    try:
        spec = importlib.util.spec_from_file_location(key, path)
        module = importlib.util.module_from_spec(spec)
    except Exception:  # noqa
        return None
    sys.modules[key] = module
    try:
        spec.loader.exec_module(module)
    except Exception:  # noqa
        sys.modules.pop(key, None)
        return None
    return module


def read_meta(packet):
    """meta.json as a dict; {} when the packet has no readable stamp.

    An absent meta.json is not a reason to refuse the table - the rows come from the repository - but it
    does change the answer to "which commit was exported", so the caller says so in its source label
    instead of reading the working tree as if it were the export (friction item 33).
    """
    try:
        with open(os.path.join(packet, "meta.json")) as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def write_temp(content, repo):
    """Put `content` (bytes) in a temporary .py file and return its path, or '' when the write fails.

    A git blob is bytes and `importlib` needs a file, so the historical copy is imported from a
    temporary file rather than exec'd by hand - which also means a SyntaxError in an old copy is caught
    by `load_module` and the caller falls back to the working tree. The scratch sits beside the
    repository (test_scratch_is_local): /tmp on the control node is a quota-limited tmpfs shared with
    other work, and a full /tmp must not be able to break the palette (bin/publish-policies.py uses
    the same FLEET_FILTER_TMP-or-<repo>/tmp rule).
    """
    scratch = os.environ.get("FLEET_FILTER_TMP") or os.path.join(repo, "tmp")
    try:
        os.makedirs(scratch, exist_ok=True)
        with tempfile.NamedTemporaryFile("wb", suffix=".py", delete=False, dir=scratch) as handle:
            handle.write(content)
        return handle.name
    except OSError:
        return ""


def exporter_source(packet, repo):
    """[(label, (path, bytes, is_temporary))] the exporter can be read from, best answer first; [] if none.

    Two sources, and the order is the whole point:

      * `bin/export-public.py` **at the private commit this packet's export was built from** - the
        commit `bin/private-commits.py:resolve_exported()` names, which is the same answer
        `commits.txt` prints in its `# exported commit ...` line. A rewrite table is a property of the
        commit that was exported; the working tree may have moved since (friction item 102's finding,
        applied to the table instead of to a commit list).
      * the working tree's copy, labelled `the working tree`. Every other tool here falls back to it the
        same way - `bin/upstream-checksums.py:read_packet_content` labels whether a file came from the
        clone or the checkout - because an unlabelled fallback is how a packet starts asserting a thing
        it did not measure.
    """
    meta = read_meta(packet)
    candidates = []
    private_commits = load_bin_module("private-commits.py", repo)
    if private_commits is not None:
        try:
            named, how = private_commits.resolve_exported(
                repo, "", meta.get("public_clone", ""), meta.get("head_sha", ""))
            sha, reason = (named or {}).get("sha", ""), str(how)
        except SystemExit as error:  # private-commits exits when the repository has no commits at all
            sha, reason = "", "bin/private-commits.py could not name a commit (%s)" % error
        if sha:
            content = git_output(repo, "show", "%s:%s" % (sha, EXPORTER))
            if content is not None:
                candidates.append(("%s at %s (%s)" % (EXPORTER, sha, reason),
                                   (write_temp(content, repo), content, True)))
    working = os.path.join(repo, EXPORTER)
    if os.path.isfile(working):
        candidates.append(("%s (the working tree of %s)" % (EXPORTER, repo),
                           (working, read_bytes(working), False)))
    return candidates


def exporter(packet, repo):
    """(module, source_label, source_bytes) for the best readable copy; (None, why, b'') when none.

    The candidates from `exporter_source()` are tried in order and the first importable one wins; a copy
    that could not be read is named in the refusal instead of being passed off as the answer.
    """
    attempted = []
    for label, source in exporter_source(packet, repo):
        module = load_module(source)
        if module is not None:
            return module, label, source[1]
        attempted.append(label)
    return None, "no readable, importable %s%s" % (
        EXPORTER, ": " + ", ".join(attempted) if attempted else " in %s" % repo), b""


def render(module, source_bytes, source_label, packet, head):
    """rewrites.txt: a header naming the source and its limits, then the two tables.

    The header is what a reviewer reads before deciding whether this file answers their question, so it
    carries the three things friction item 119 says such a file owes: which copy of the exporter was
    read, that a published body is byte-identical to a private one only when it matches no rule, and
    that the shipped topology policies change for a second reason - they are re-rendered after the
    rewrite - so a policy digest can move with no rule touching it. That second caveat is exactly the
    shape of PR #198's finding, and a table without it would still leave the reviewer guessing.
    """
    rewrites = list(getattr(module, "REWRITES", ()))
    renames = dict(getattr(module, "RENAMES", {}))
    header = [
        "# export rewrites: every rule bin/export-public.py applies to a published file body",
        "# (friction item 218: the checksums.txt rationale of friction item 9, applied to the rewrites",
        "# instead of to version pins, so a published hash can be adjudicated from the packet)",
        "# how these rows are chosen, and every limit: bin/export-rewrites.py",
        "# source: %s" % source_label,
        "# source sha256: %s" % hashlib.sha256(source_bytes).hexdigest(),
        "# packet: %s%s" % (packet, "  head %s" % head if head else ""),
        "# summary: %d rewrite(s), %d rename(s)" % (len(rewrites), len(renames)),
        "",
        "# A published file is byte-identical to its private source only when its bytes match no rule",
        "# below; every other mismatch is the expected output of a rewrite, not a finding. Apply the",
        "# rules in the order printed, top to bottom, with `re.sub` - which is what the exporter's",
        "# own rewrite() does - and the private blob becomes the published blob. Two cases change",
        "# further than that: a path listed in RENAMES is published under its new name, and the",
        "# shipped topology policies are re-rendered after the rewrite, so a policy digest can move",
        "# with no rule touching it.",
        "",
        "rewrites (REWRITES, applied in this order; pattern  ->  replacement)",
    ]
    body = [ROW % (pattern, repl) for pattern, repl in rewrites]
    body.append("")
    body.append("renames (RENAMES, private path -> published path)")
    body.extend(RENAME_ROW % (old, new) for old, new in sorted(renames.items()))
    return "\n".join(header + body) + "\n"


def report(packet, repo):
    """The report text for one packet, or None when no exporter could be read.

    One call for both the file and the `--out -` form, so the bytes written and the bytes printed cannot
    be two different answers (friction item 12's complaint about this repository's own scripts).
    """
    module, label, content = exporter(packet, repo)
    if module is None:
        sys.stderr.write("export-rewrites: %s: %s\n" % (packet, label))
        return None
    return render(module, content, label, packet, read_meta(packet).get("head_sha", ""))


def main(argv=None):
    """CLI: `--packet DIR [--repo ROOT] [--out FILE]`; writes the report, exits 0 or 2."""
    parser = argparse.ArgumentParser(
        description="Record bin/export-public.py's rewrite and rename tables for one review packet")
    parser.add_argument("--packet", required=True, help="the review packet directory to report on")
    parser.add_argument("--repo", default=os.environ.get("FLEET_FILTER_REPO")
                        or os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        help="the private checkout to read bin/export-public.py from")
    parser.add_argument("--out", default="",
                        help="file to write (default <packet>/rewrites.txt; - is stdout)")
    args = parser.parse_args(argv)

    text = report(args.packet, args.repo)
    if text is None:
        return EXIT_CANNOT_ANSWER
    if args.out == "-":
        sys.stdout.write(text)
        return EXIT_OK
    destination = args.out or os.path.join(args.packet, "rewrites.txt")
    try:
        with open(destination, "w") as handle:
            handle.write(text)
    except OSError as error:
        sys.stderr.write("export-rewrites: cannot write %s: %s\n" % (destination, error))
        return EXIT_CANNOT_ANSWER
    rows = [line for line in text.splitlines() if line.startswith("  ")]
    print("export-rewrites: wrote %s (%d table row(s))" % (destination, len(rows)))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
