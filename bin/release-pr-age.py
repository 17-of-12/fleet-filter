#!/usr/bin/env python3
"""Age in hours of the open pull request on a release branch, and its number.

The drift publisher needs one number to decide whether a release pull request is progressing or stuck:
a branch that has been open past the limit without a green gate blocks every publish behind it, and
nothing else in the loop ages it out. Printing "<hours> <number>" keeps that decision in the shell where
the rest of the guard lives, and keeps the network code in one place.
"""

import argparse
import datetime
import json
import os
import subprocess
import sys
import urllib.request

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = "https://api.github.com/repos/17-of-12/fleet-filter"


def token():
    """A freshly minted installation token."""
    out = subprocess.run([os.path.join(REPO, "bin", "github-token.py")], capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit("release-pr-age: cannot mint a token: " + out.stderr.strip()[:200])
    return out.stdout.strip()


def age_hours(branch, value):
    """(hours, number) for the open pull request on that branch; exits 1 when there is none."""
    request = urllib.request.Request(API + "/pulls?state=open&per_page=100",
                                     headers={"Authorization": "Bearer " + value,
                                              "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        pulls = json.load(response)
    for pull in pulls:
        if pull.get("head", {}).get("ref") == branch:
            created = datetime.datetime.fromisoformat(pull["created_at"].replace("Z", "+00:00"))
            now = datetime.datetime.now(datetime.timezone.utc)
            return (now - created).total_seconds() / 3600.0, pull["number"]
    return None


def main(argv=None):
    """Print "<hours> <number>" for the branch, or nothing when it is not open."""
    parser = argparse.ArgumentParser(description="How long a release pull request has been open")
    parser.add_argument("--branch", required=True)
    args = parser.parse_args(argv)
    found = age_hours(args.branch, token())
    if not found:
        return 1
    print("%.1f %d" % found)
    return 0


if __name__ == "__main__":
    sys.exit(main())
