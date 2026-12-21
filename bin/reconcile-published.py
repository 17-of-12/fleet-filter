#!/usr/bin/env python3
"""Move a lifecycle record to `published` when its work is already on the public tree.

Why this exists
---------------
`published` was written only when a release pull request merged. That is not the only route to public:
the hourly drift publish copies the whole private tree, so a released exploit's manifest appears on
public main without any release pull request being involved. Eleven records sat in that shape on
2026-12-12 while the tree already carried their work - accurate as history, wrong as a record, and
nothing compared the two until `bin/ops-watch.py` learned to.

The lane that owns publication repairs it. This script reads the public tree, and for a record in
`released` or `reviewing` whose ledger manifest is already there, moves it to `published` with the
evidence in the history entry. It does not touch a `published` record whose manifest is missing: that
is a claim the tree contradicts, and moving it is not the repair - the tree is.

    bin/reconcile-published.py              # report what would move
    bin/reconcile-published.py --apply      # move it
    bin/reconcile-published.py --state DIR  # a scratch lifecycle, for tests

Exit status: 0 when the comparison ran (whether or not anything moved), 2 when it could not look.
"""

import argparse
import glob
import importlib.util
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(HERE)


def bin_path(name):
    """A sibling bin/ script, resolved from the checkout.

    The dispatcher runs a copy of a lane script from its pass snapshot (tmp/dispatch/run/<pass>/bin),
    not from the checkout, so `HERE` is the snapshot and the minting script and loop-state.py are not
    beside it: the first reconcile-lane run answered 'no installation token' (2026-12-21T16:13Z).
    FLEET_FILTER_REPO still points at the checkout, so that is asked first.
    """
    candidate = os.path.join(REPO, "bin", name)
    return candidate if os.path.exists(candidate) else os.path.join(HERE, name)
DEFAULT_STATE = "/var/lib/fleet-filter"
CANNOT_LOOK = 2


def loop_state():
    """The state machine module itself, so a move is the same move every other caller makes."""
    spec = importlib.util.spec_from_file_location("loop_state", bin_path("loop-state.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def token():
    """A fresh installation token, or None when the minter is absent or refused."""
    minter = bin_path("github-token.py")
    if not os.path.exists(minter):
        return None
    out = subprocess.run([sys.executable, minter], capture_output=True, text=True)
    return out.stdout.strip() if out.returncode == 0 and out.stdout.strip() else None


def on_public_main(path, token_value):
    """True when the path exists on public main, False when it does not, raise when unanswerable."""
    request = urllib.request.Request(
        "https://api.github.com/repos/17-of-12/fleet-filter/contents/%s?ref=main" % path,
        headers={"Authorization": "Bearer " + token_value,
                 "Accept": "application/vnd.github+json", "User-Agent": "reconcile-published"})
    try:
        with urllib.request.urlopen(request, timeout=30):
            return True
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise


def records(state):
    """Every lifecycle record, as (cve, state) - the file's own fields, so a rename cannot mislead."""
    found = []
    for path in sorted(glob.glob(os.path.join(state, "lifecycle", "*.json"))):
        try:
            with open(path) as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            continue
        if record.get("cve") and record.get("state"):
            found.append((record["cve"], record["state"]))
    return found


def main(argv=None):
    """Compare, print, and move only when asked."""
    parser = argparse.ArgumentParser(description="Record published work the public tree already has")
    parser.add_argument("--apply", action="store_true", help="move the records; default is a report")
    parser.add_argument("--state", default=os.environ.get("FLEET_FILTER_STATE") or DEFAULT_STATE,
                        help="the state root holding lifecycle/ (default: %s)" % DEFAULT_STATE)
    parser.add_argument("--repo", default=REPO, help="the checkout the records belong to")
    args = parser.parse_args(argv)

    state_module = loop_state()
    state_module.REPO = args.repo
    token_value = token()
    if not token_value:
        print("reconcile-published: cannot look: no installation token")
        return CANNOT_LOOK

    moved = 0
    claims = []
    try:
        for cve, current in records(args.state):
            if current not in ("released", "reviewing", "published"):
                continue
            manifest = "lab/exploits/%s/manifest.json" % cve
            present = on_public_main(manifest, token_value)
            if present and current in ("released", "reviewing"):
                if not args.apply:
                    print("%-18s %s -> published (would move: %s is on public main)"
                          % (cve, current, manifest))
                    moved += 1
                    continue
                state_module.transition(
                    cve, "published", "reconciled: %s is on public main" % manifest,
                    owner="reconcile-published")
                print("%-18s %s -> published (%s is on public main)" % (cve, current, manifest))
                moved += 1
            elif present is False and current == "published":
                claims.append(cve)
    except (urllib.error.URLError, OSError) as error:
        print("reconcile-published: cannot look: %s" % error)
        return CANNOT_LOOK

    if claims:
        print("reconcile-published: %d published claim(s) the public tree contradicts: %s"
              % (len(claims), ", ".join(claims)))
    print("reconcile-published: %d record(s) %s, %d claim(s) contradicted"
          % (moved, "moved" if args.apply else "would move", len(claims)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
