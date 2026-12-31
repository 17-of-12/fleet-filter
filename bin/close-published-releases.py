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
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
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
    """Whether this pull request is a release branch's export (any release/ branch except drift)."""
    ref = (pull.get("head") or {}).get("ref") or ""
    return ref.startswith("release/") and not ref.startswith("release/drift-")


def call(path, value):
    """One GitHub API GET, as decoded JSON."""
    request = urllib.request.Request(
        API + path, headers={"Authorization": "Bearer " + value,
                             "Accept": "application/vnd.github+json",
                             "User-Agent": "close-published-releases"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def open_releases(value):
    """Every open pull request, following pages while a full page comes back.

    "Every" is load-bearing twice over here: this list is what closes the leftover pull requests, and
    since the branch sweep it is also the only thing standing between prune_branches and deleting the
    branch of a live pull request - `open_heads` is built from it. A single `per_page=100` request
    cannot answer for more than 100 open pull requests, which is the same defect the commit above
    fixed in branch_pulls ("one page of ten is not 'every'") while leaving its own guard single-page,
    and the empty-vs-broken distinction matches that read too: a page that is not a list is refused
    rather than returned as nothing.
    """
    pulls = []
    for page in range(1, 11):
        request = urllib.request.Request(
            API + "/pulls?state=open&per_page=100&page=%d" % page,
            headers={"Authorization": "Bearer " + value,
                     "Accept": "application/vnd.github+json",
                     "User-Agent": "close-published-releases"})
        with urllib.request.urlopen(request, timeout=30) as response:
            rows = json.load(response)
        if not isinstance(rows, list):
            raise ValueError("the open pull requests answer was not a list")
        pulls.extend(rows)
        if len(rows) < 100:
            break
    return pulls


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


def list_branches(value):
    """Every branch on the public repository, following pages while a full page comes back."""
    branches = []
    for page in range(1, 11):
        request = urllib.request.Request(
            API + "/branches?per_page=100&page=%d" % page,
            headers={"Authorization": "Bearer " + value,
                     "Accept": "application/vnd.github+json",
                     "User-Agent": "close-published-releases"})
        with urllib.request.urlopen(request, timeout=30) as response:
            rows = json.load(response)
        if not isinstance(rows, list):
            raise ValueError("the branches answer was not a list")
        branches.extend(rows)
        if len(rows) < 100:
            break
    return branches


def branch_pulls(value, branch):
    """Every pull request GitHub associates with one head branch, open or closed.

    One page of ten is not "every": an open pull request sitting beyond the first page used to make
    the branch read as "every pull request on it is closed", which is exactly the case prune_branches
    refuses to delete. Paginated the way list_branches above it is, so the two reads of the same
    repository agree on what "all" means, and a page that is not a list is refused rather than
    silently emptied.
    """
    pulls = []
    for page in range(1, 11):
        query = urllib.parse.urlencode({"state": "all", "head": "17-of-12:" + branch,
                                        "per_page": 100, "page": page})
        request = urllib.request.Request(
            API + "/pulls?" + query,
            headers={"Authorization": "Bearer " + value,
                     "Accept": "application/vnd.github+json",
                     "User-Agent": "close-published-releases"})
        with urllib.request.urlopen(request, timeout=30) as response:
            rows = json.load(response)
        if not isinstance(rows, list):
            raise ValueError("the pull requests answer for %s was not a list" % branch)
        pulls.extend(rows)
        if len(rows) < 100:
            break
    return pulls


def delete_branch(value, branch):
    """DELETE one branch ref; return the HTTP status (204 deleted, 404 already gone)."""
    request = urllib.request.Request(
        API + "/git/refs/heads/" + branch, method="DELETE",
        headers={"Authorization": "Bearer " + value,
                 "Accept": "application/vnd.github+json",
                 "User-Agent": "close-published-releases"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            response.read()
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def prune_branches(value, state_dir, dry_run=False, open_heads=()):
    """Delete public branches that no open pull request owns and that nothing is waiting on.

    The public branch list reached 27 on 2026-12-29: every one was either a merged dependabot
    branch, a release branch whose CVE record already reads published (the PR was closed by this
    script but its branch stayed), a stale drift branch, or a superseded re-cut branch. None was
    needed. The rules are deliberately conservative:
      * main, gh-pages and any branch of an open pull request are never touched;
      * only `release/` and `dependabot/` branches are candidates (a human branch is not ours);
      * a release/cve-* branch whose record does not read `published` is kept even when its pull
        request is closed - close-published-releases keeps it for the re-cut (or a fresh session)
        when it ages a stale release out;
      * any other candidate is deleted only when GitHub has pull request history for it and every
        associated pull request is closed (merged or abandoned).
    `failed` counts refusals so the lane's exit status stays honest; dry runs print and delete
    nothing.
    """
    failed = 0
    try:
        branches = list_branches(value)
    except Exception as problem:
        print("close-published-releases: cannot list branches: %s" % problem, file=sys.stderr)
        return 1
    open_heads = set(open_heads or ())
    for row in branches:
        if not isinstance(row, dict):
            continue
        name = row.get("name") or ""
        if name in ("main", "gh-pages") or name in open_heads:
            continue
        if not (name.startswith("release/") or name.startswith("dependabot/")):
            continue
        cve = cve_of({"head": {"ref": name}})
        if name.startswith("release/cve-"):
            if record_state(cve, state_dir) != "published":
                continue
            reason = "%s is published" % cve
        else:
            try:
                pulls = branch_pulls(value, name)
            except Exception as problem:
                print("close-published-releases: cannot read pull requests for %s: %s" % (name, problem),
                      file=sys.stderr)
                failed += 1
                continue
            if not pulls or any((p or {}).get("state") == "open" for p in pulls):
                continue
            reason = "every pull request on it is closed"
        if dry_run:
            print("close-published-releases: would delete branch %s (%s)" % (name, reason))
            continue
        status = delete_branch(value, name)
        if status in (204, 404):
            print("close-published-releases: deleted branch %s (%s)" % (name, reason))
        else:
            print("close-published-releases: could not delete branch %s: HTTP %s" % (name, status),
                  file=sys.stderr)
            failed += 1
    return failed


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
        # Whole token: `CVE-2026-15426` is a prefix of `CVE-2026-154269`, and a prefix match would
        # judge a stranded release as "already has a PR" and never republish it.
        pattern = re.compile(r"(?<![A-Za-z0-9])" + re.escape(cve) + r"(?!\d)", re.I)
        if any(pattern.search(text) for text in texts):
            continue
        lost.append(cve)
    return lost


# A check run that concluded anything other than success (or is still going) is not green: an
# enumerated FAILING set left a gate that concluded `skipped`/`neutral`/`stale` stuck open for ever -
# the red-release-PR-blocks-drift failure the guard exists to kill (verified review, 2026-12-21).
WAITING = ("queued", "in_progress", "waiting", "requested", "pending")
STALE_GRACE_MINUTES = 60         # a pull request updated this recently is live work, never stale


def newest_run(runs, name):
    """The newest check run of one name: a run with no completion time is the newest fact about it.

    The third rank element (`completed_at`) is `prs-needing-review.run_rank`'s tie-break: two completed
    runs with equal `started_at` resolve by recency, not by the API's list order.
    """
    best = None
    for run in runs:
        if run.get("name") != name:
            continue
        key = (0 if run.get("completed_at") else 1, run.get("started_at") or "",
               run.get("completed_at") or "")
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
    # A release branch is reused: a >24h pull request whose head was republished seconds ago has no
    # check runs yet. Closing on "no gate" there would race the session that just republished it.
    updated = stamp_any(pull.get("updated_at"))
    if updated is not None and (now - updated) / 60 < STALE_GRACE_MINUTES:
        return False, ""
    try:
        runs = call("/commits/%s/check-runs?per_page=100" % pull["head"]["sha"],
                    value).get("check_runs", [])
    except Exception:
        return False, ""
    gate, verdict = newest_run(runs, "gate"), newest_run(runs, "agent-review")
    gate_said, verdict_said = said(gate), said(verdict)
    if verdict_said and verdict_said != "success" and verdict_said not in WAITING:
        return True, "the agent-review verdict is %s while the gate reads %s" % (
            verdict_said, gate_said or "absent")
    if gate_said and gate_said != "success" and gate_said not in WAITING:
        return True, "the gate is not green - it reported %s" % gate_said
    if gate is None:
        return True, "no gate check was reported for this commit"
    return False, ""


def stamp_any(text):
    """A GitHub timestamp (`2026-12-21T00:00:00Z`) as epoch seconds, or None."""
    try:
        return calendar.timegm(time.strptime((text or "")[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, TypeError):
        return None


def main(argv=None):
    """Close the leftover release pull requests; print one line per action."""
    parser = argparse.ArgumentParser(description="Close release pull requests already published")
    parser.add_argument("--dry-run", action="store_true", help="list without commenting or closing")
    parser.add_argument("--close-published-only", action="store_true",
                        help="only close release PRs whose CVE record reads published (cheap: what "
                             "publish-if-drift calls inside its gate step)")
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
    # (CVE-2026-150728, CVE-2026-146888). Republish through release-cve.sh --pr-only. At most two per
    # run, and a bounded timeout: the reconcile lane gives this step 3600s, and a publish takes most of
    # a gate.
    republishes = 0 if args.close_published_only else 2
    republish_started = time.time()
    for cve in (released_without_pr(os.path.join(args.state, "lifecycle"), pulls, time.time())[:republishes]
                if republishes else []):
        if args.dry_run:
            print("close-published-releases: would republish %s (release-cve.sh --pr-only)" % cve)
            continue
        script = repo_bin("release-cve.sh")
        # Bounded and group-killed: subprocess.run's timeout kills only the bash pid, leaving the
        # publish's gate grandchildren running (and holding the worktree lock) into the next tick, and a
        # TimeoutExpired would escape main() so the close and aging loops never ran.
        if time.time() - republish_started > 1800:
            print("close-published-releases: deferring the remaining republishes to the next run")
            break
        proc = subprocess.Popen(["bash", script, "--cve", cve, "--pr-only"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                start_new_session=True)
        try:
            out, err = proc.communicate(timeout=1500)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=10)
            except Exception:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except Exception:
                    pass
            proc.communicate()
            print("close-published-releases: release-cve.sh --pr-only for %s timed out after 1500s"
                  % cve, file=sys.stderr)
            failed += 1
            continue
        if proc.returncode != 0:
            print("close-published-releases: release-cve.sh --pr-only for %s failed: %s"
                  % (cve, (err or out).strip()[-200:]), file=sys.stderr)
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

    failed += prune_branches(value, args.state, dry_run=args.dry_run,
                             open_heads={(p.get("head") or {}).get("ref") for p in pulls
                                         if isinstance(p, dict)})
    if args.close_published_only:
        return 1 if failed else 0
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
        # The state was read before the close API calls; a merge can land in between, so read it again
        # now and never downgrade a record that reached `published` in that window.
        if record_state(cve, args.state) == "published":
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
            print("close-published-releases: could not queue %s for a re-cut; a session has to "
                  "re-cut it" % cve, file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
