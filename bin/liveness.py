#!/usr/bin/env python3
"""Run the commands this project tells people to run, and require an effect rather than a status.

Why this exists
---------------
Technical Report 001 from this programme records the defect it rates highest: a documented command that
exits 0 having done nothing. Its example was a script with no `__main__` guard, whose documented
invocation succeeded silently; the agent using it recorded success and moved on, and the cost landed
somewhere else entirely. Nothing in that run reported anything, because from the run's point of view
nothing went wrong.

This is the instrumented mechanism the report says must not depend on an agent choosing to look. Each
entry in config/documented-commands.yaml names a command the project recommends, the exit status it should
return, and the effect that proves it did something: output on stdout, a string in that output, or a file
that exists afterwards. A command that exits 0 and prints nothing fails here.

Scope: read-only commands, no network, no root. State-mutating commands belong in
bin/rehearse-failures.sh, which works in a scratch tree.

Exit codes: 0 every command had an effect; 1 at least one did not; 2 the list could not be read.
"""

import argparse
import json
import os
import subprocess
import sys

import yaml

# Environment first, for the same reason as bin/correction.py: the installed copy lives in
# /usr/local/sbin, where the command list is not beside it.
REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIST = os.path.join(REPO, "config", "documented-commands.yaml")


def load(path=None):
    """Read the command list; a missing or malformed file is an error, not an empty pass."""
    path = path or LIST
    with open(path) as handle:
        document = yaml.safe_load(handle) or {}
    commands = document.get("commands") or []
    if not commands:
        raise SystemExit("liveness: %s lists no commands; an empty list checks nothing" % path)
    return commands


def judge(entry, completed):
    """Decide whether one command had the effect its entry claims; return a list of reasons it did not."""
    expect = entry.get("expect") or {}
    problems = []
    wanted = expect.get("exit", 0)
    if completed.returncode != wanted:
        problems.append("exit %d, expected %d" % (completed.returncode, wanted))
    stdout = completed.stdout or ""
    if expect.get("stdout_nonempty") and not stdout.strip():
        problems.append("printed nothing on stdout")
    for needle in expect.get("contains") or []:
        if needle not in stdout:
            problems.append("stdout does not contain %r" % needle)
    for path in expect.get("files") or []:
        if not os.path.exists(os.path.join(REPO, path)):
            problems.append("did not produce %s" % path)
    return problems


def run_entry(entry, repo=None):
    """Execute one entry in the repository and return (name, problems, detail)."""
    repo = repo or REPO
    argv = [os.path.join(repo, command) if command.startswith("bin/") else command
            for command in entry["command"]]
    # bin/*.py files are scripts with a shebang; bin/*.sh are too. Running them by path keeps this
    # check honest about what a reader would actually type.
    if argv[0].endswith(".py"):
        argv = [sys.executable] + argv
    elif argv[0].endswith(".sh"):
        argv = ["bash"] + argv
    timeout = int((entry.get("expect") or {}).get("timeout_seconds", 120))
    try:
        completed = subprocess.run(argv, cwd=repo, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return entry["name"], ["did not finish within %ds" % timeout], ""
    problems = judge(entry, completed)
    detail = (completed.stderr or completed.stdout or "").strip().splitlines()[-1:] or [""]
    return entry["name"], problems, detail[0][:120]


def main(argv=None):
    """Run the list and report; the exit status is the finding."""
    parser = argparse.ArgumentParser(description="Check that documented commands do something.")
    parser.add_argument("--list", action="store_true", help="print the commands and their effects")
    parser.add_argument("--json", action="store_true", help="machine-readable results")
    parser.add_argument("--only", default="", help="run entries whose name contains this substring")
    args = parser.parse_args(argv)

    try:
        entries = load()
    except (OSError, SystemExit) as problem:
        print("liveness: %s" % problem, file=sys.stderr)
        return 2

    if args.list:
        for entry in entries:
            print("%-46s %s" % (entry["name"], " ".join(entry["command"])))
        return 0

    if args.only:
        entries = [e for e in entries if args.only.lower() in e["name"].lower()]
        if not entries:
            print("liveness: no entry matches %r" % args.only, file=sys.stderr)
            return 2

    results = []
    failures = 0
    for entry in entries:
        name, problems, detail = run_entry(entry)
        results.append({"name": name, "command": " ".join(entry["command"]),
                        "problems": problems, "detail": detail})
        if problems:
            failures += 1
            print("FAIL  %s" % name)
            for problem in problems:
                print("      %s%s" % (problem, (" | " + detail) if detail else ""))
        else:
            print("ok    %s" % name)

    if args.json:
        print(json.dumps(results, indent=2))
    print("\n%d command(s), %d without an effect" % (len(results), failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
