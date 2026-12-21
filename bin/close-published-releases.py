#!/usr/bin/env python3
"""Close release pull requests whose CVE is already published.

A release pull request is the public-tree export of one CVE's work, opened by the release lane and
merged by the review lane. When another export publishes the same work first - a later release, a
drift publish - the earlier pull request is left behind. Its lifecycle record reads `published` (the
reconciler saw the manifest on public main), its base has moved so no verdict can be recorded against
it (`bin/publish-review.py` exits 3 on a stale base, `bin/recut-pr.py` refuses a branch whose commits
main already carries), and `bin/prs-needing-review.py` keeps selecting it. That is what happened on
2026-12-21: #169 spent an hour in a review session, the verdict was PASS, nothing was recorded, and the
same pull request was picked again on the next pass - while the drift guard deferred to the oldest of
eight such pull requests and published nothing.

So a release pull request whose record already reads `published` is closed with a comment naming the
record, and nothing is recorded or requeued: the work is out, and the record is the proof.

It also owns the rest of the release-PR lifecycle the bash guard in publish-if-drift.sh used to carry:
a release PR older than FLEET_FILTER_RELEASE_STALE_HOURS (24) whose gate is not green, or whose
agent-review verdict failed, is closed, the CVE recorded `decided` and returned to the work queue for a
fresh session to re-cut (a green gate is kept - it is a merge candidate). And a `released` record with
no open pull request is a session that merged and died before its PR; `release-cve.sh --pr-only`
republishes it. `--dry-run` lists without acting.

Exit: 0 closed something or nothing to close, 1 could not look or could not close, 2 no token.
"""

import argparse
import calendar
import glob
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

REPO = "17-of-12/fleet-filter"
API = "https://api.github.com/repos/" + REPO
BIN = os.path.dirname(os.path.abspath(__file__))
# The dispatcher runs a copy from its pass snapshot, not from the checkout: ask FLEET_FILTER_REPO for
# the checkout's bin/ first, or the minting script and release-cve.sh are not beside the copy and the
# first reconcile-lane run answered 'cannot mint a token' (2026-12-21T16:44Z).
REPO_ROOT = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(BIN)


def repo_bin(name):
    """The checkout's bin/ script, or the sibling of this copy when there is no checkout."""
    candidate = os.path.join(REPO_ROOT, "bin", name)
    return candidate if os.path.exists(candidate) else os.path.join(BIN, name)


def token():
    """Mint an installation token; exit 2 when it cannot be minted, not 0."""
    minter = repo_bin("github-token.py")
    out = subprocess.run([minter], capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip():
        print("close-published-releases: cannot mint a token: " + out.stderr.strip()[:200],
              file=sys.stderr)
        sys.exit(2)
    return out.stdout.strip()


def cve_of(pull):
    """The CVE id this pull request names, upper-cased, from its title first and branch second."""
    for text in ((pull.get("title") or ""), ((pull.get("head") or {}).get("ref") or "")):
        found = re.search(r"CVE-\d{4}-\d+", text, re.I)
        if found:
            return found.group(0).upper()
    return ""


def record_state(cve, state_dir):
    """The lifecycle record's state for this CVE, or '' when the file is absent or unreadable."""
    if not cve:
        return ""
    try:
        with open(os.path.join(state_dir, "lifecycle", cve + ".json")) as handle:
            return (json.load(handle) or {}).get("state") or ""
    except (OSError, ValueError):
        return ""


def is_release(pull):
    """Whether this pull request is a release branch's export."""
    ref = (pull.get("head") or {}).get("ref") or ""
    return ref.startswith("release/cve-") or ref.startswith("release/2026-")


def call(path, value):
    """One GitHub API GET, as decoded JSON."""
    request = urllib.request.Request(
        API + path, headers={"Authorization": "Bearer " + value,
                             "Accept": "application/vnd.github+json",
                             "User-Agent": "close-published-releases"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def open_releases(value):
    """Every open pull request on a release branch."""
    request = urllib.request.Request(API + "/pulls?state=open&per_page=100",
                                     headers={"Authorization": "Bearer " + value,
                                              "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def close_pull(number, value, body):
    """Post the comment and close the pull request; raise on any answer that is not a success."""
    for method, path, payload in (
            ("POST", "/issues/%d/comments" % number, {"body": body}),
            ("PATCH", "/pulls/%d" % number, {"state": "closed"})):
        request = urllib.request.Request(
            API + path, method=method, data=json.dumps(payload).encode(),
            headers={"Authorization": "Bearer " + value,
                     "Accept": "application/vnd.github+json",
                     "Content-Type": "application/json", "User-Agent": "close-published-releases"})
        with urllib.request.urlopen(request, timeout=30) as response:
            response.read()


def released_without_pr(records_dir, pulls, now, min_age_minutes=30):
    """CVEs whose record reads `released` with no open pull request naming them.

    `released` means the work is on private main and the release lane owns it. A session that merged
    and died before opening its pull request leaves that state with nothing open: CVE-2026-150728 and
    CVE-2026-146888 both had to be finished by hand with a publish and a PR. The repair is
    `bin/release-cve.sh --cve <CVE> --pr-only`, which re-exports and opens the pull request.
    """
    texts = [(p.get("title") or "") + " " + ((p.get("head") or {}).get("ref") or "")
             for p in pulls if isinstance(p, dict)]
    lost = []
    for path in sorted(glob.glob(os.path.join(records_dir, "*.json"))):
        try:
            with open(path) as handle:
                record = json.load(handle) or {}
        except (OSError, ValueError):
            continue
        if record.get("state") != "released":
            continue
        try:
            at = calendar.timegm(time.strptime((record.get("state_at") or "")[:19],
                                               "%Y-%m-%dT%H:%M:%S"))
        except ValueError:
            at = None
        if at is not None and (now - at) / 60 < min_age_minutes:
            continue
        cve = record.get("cve") or os.path.basename(path)[:-5]
        if any(cve.lower() in text.lower() for text in texts):
            continue
        lost.append(cve)
    return lost


FAILING = ("failure", "timed_out", "cancelled", "action_required", "startup_failure")


def newest_run(runs, name):
    """The newest check run of one name: a run with no completion time is the newest fact about it."""
    best = None
    for run in runs:
        if run.get("name") != name:
            continue
        key = (0 if run.get("completed_at") else 1, run.get("started_at") or "")
        if best is None or key > best[0]:
            best = (key, run)
    return best[1] if best else None


def said(run):
    """What a check run concluded, or its status while it has not concluded, or '' when absent."""
    return (run.get("conclusion") or run.get("status") or "unknown") if run else ""


def stalled(pull, value, now, limit_hours):
    """(close?, reason) for an open release pull request past the limit.

    Ported from the bash guard publish-if-drift.sh carried (friction-165's follow-up): a release PR
    older than the limit whose gate is not green, or whose agent-review verdict is a failure, is not a
    merge candidate and blocks every publish behind it - the review lane does not select a red PR and
    nothing else ages it out. A green gate is kept: it is a merge candidate, not a stale branch. A run
    still in progress is kept too - nothing has failed yet.
    """
    try:
        created = calendar.timegm(time.strptime(pull["created_at"], "%Y-%m-%dT%H:%M:%SZ"))
    except (KeyError, ValueError):
        return False, ""
    if (now - created) / 3600.0 < limit_hours:
        return False, ""
    try:
        runs = call("/commits/%s/check-runs?per_page=100" % pull["head"]["sha"],
                    value).get("check_runs", [])
    except Exception:
        return False, ""
    gate, verdict = newest_run(runs, "gate"), newest_run(runs, "agent-review")
    gate_said, verdict_said = said(gate), said(verdict)
    if verdict_said in FAILING:
        return True, "the agent-review verdict is %s while the gate reads %s" % (
            verdict_said, gate_said or "absent")
    if gate_said in FAILING:
        return True, "the gate is not green - it reported %s" % gate_said
    if gate is None:
        return True, "no gate check was reported for this commit"
    return False, ""


def main(argv=None):
    """Close the leftover release pull requests; print one line per action."""
    parser = argparse.ArgumentParser(description="Close release pull requests already published")
    parser.add_argument("--dry-run", action="store_true", help="list without commenting or closing")
    parser.add_argument("--state", default=os.environ.get("FLEET_FILTER_STATE") or "/var/lib/fleet-filter")
    args = parser.parse_args(argv)

    value = token()
    try:
        pulls = open_releases(value)
    except Exception as problem:
        print("close-published-releases: cannot list pull requests: %s" % problem, file=sys.stderr)
        return 1
    if not isinstance(pulls, list):
        print("close-published-releases: the pull request list was not a list", file=sys.stderr)
        return 1

    failed = 0
    # A released record with no open pull request is a session that merged and died before the PR
    # (CVE-2026-150728, CVE-2026-146888). Republish through release-cve.sh --pr-only.
    for cve in released_without_pr(os.path.join(args.state, "lifecycle"), pulls, time.time()):
        if args.dry_run:
            print("close-published-releases: would republish %s (release-cve.sh --pr-only)" % cve)
            continue
        script = repo_bin("release-cve.sh")
        done = subprocess.run(["bash", script, "--cve", cve, "--pr-only"],
                              capture_output=True, text=True, timeout=3600)
        if done.returncode != 0:
            print("close-published-releases: release-cve.sh --pr-only for %s failed: %s"
                  % (cve, (done.stderr or done.stdout).strip()[-200:]), file=sys.stderr)
            failed += 1
        else:
            print("close-published-releases: republished %s through a pull request" % cve)
    for pull in sorted((p for p in pulls if isinstance(p, dict) and is_release(p)),
                       key=lambda p: p.get("number") or 0):
        number = pull.get("number")
        cve = cve_of(pull)
        if record_state(cve, args.state) != "published":
            continue
        if args.dry_run:
            print("close-published-releases: would close #%s (%s): %s is already published"
                  % (number, (pull.get("head") or {}).get("ref"), cve))
            continue
        try:
            close_pull(number, value, (
                "Closed automatically: the lifecycle record for %s already reads `published` - the "
                "manifest is on public main - so this release pull request is a leftover of an export "
                "an earlier merge already carried. Its base has moved, so no verdict can be recorded "
                "against it. Nothing is requeued." % cve))
        except Exception as problem:
            print("close-published-releases: could not close #%s: %s" % (number, problem),
                  file=sys.stderr)
            failed += 1
            continue
        print("close-published-releases: closed #%s (%s): %s is already published"
              % (number, (pull.get("head") or {}).get("ref"), cve))

    # The stale-release aging publish-if-drift.sh used to carry inline: once a release pull request is
    # past the limit and no review can save it, close it, record the CVE decided and return it to the
    # queue so a fresh session re-cuts it from current main (friction: a red release PR blocked the
    # drift lane for ever). A published record is never downgraded - those were closed above.
    limit_hours = float(os.environ.get("FLEET_FILTER_RELEASE_STALE_HOURS") or 24)
    now = time.time()
    for pull in sorted((p for p in pulls if isinstance(p, dict) and is_release(p)),
                       key=lambda p: p.get("number") or 0):
        number = pull.get("number")
        cve = cve_of(pull)
        if record_state(cve, args.state) == "published":
            continue
        doomed, reason = stalled(pull, value, now, limit_hours)
        if not doomed:
            continue
        hours = (now - calendar.timegm(time.strptime(pull["created_at"], "%Y-%m-%dT%H:%M:%SZ"))) / 3600
        requeue = ("the branch is kept and the CVE was returned to the work queue, so a fresh session "
                   "re-cuts it from current main") if cve else (
                   "the branch is kept; the CVE could not be read from the title, so nothing was requeued")
        if args.dry_run:
            print("close-published-releases: would close stale #%s (%s, open %.0fh): %s"
                  % (number, (pull.get("head") or {}).get("ref"), hours, reason))
            continue
        try:
            close_pull(number, value, (
                "Closed automatically: measured open %.0fh, past the %.0fh stale-release limit, and %s; "
                "%s." % (hours, limit_hours, reason, requeue)))
        except Exception as problem:
            print("close-published-releases: could not close #%s: %s" % (number, problem),
                  file=sys.stderr)
            failed += 1
            continue
        print("close-published-releases: closed stale #%s (%s): %s"
              % (number, (pull.get("head") or {}).get("ref"), reason))
        if not cve:
            continue
        because = ("release pull request #%s closed after %.0fh: %s; re-cut from current main"
                   % (number, hours, reason))
        subprocess.run([sys.executable, repo_bin("loop-state.py"), "record", cve,
                        "--to", "decided", "--force", "--owner", "drift", "--because", because],
                       capture_output=True, text=True, timeout=120)
        queue_dir = os.environ.get("FLEET_FILTER_QUEUE") or os.path.join(args.state, "workqueue")
        queued = subprocess.run([sys.executable, repo_bin("queue-item.py"),
                                 "--cve", cve, "--source", "drift",
                                 "--reason", "re-cut after stale release #%s" % number,
                                 "--queue-dir", queue_dir], capture_output=True, text=True, timeout=120)
        if queued.returncode != 0:
            print("close-published-releases: could not queue %s for a re-cut; it needs a person"
                  % cve, file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
