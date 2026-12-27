#!/usr/bin/env python3
"""Print the oldest open pull request that still needs a verdict, and in which mode.

Why this exists: `bin/release-cve.sh` deliberately stops after opening the pull request, but the
review-and-merge step used to depend on the agent session that opened it having time left. When the
session hit its hour, the pull request sat open until someone merged it - which is not the design.

So the queue is the pull requests themselves. This prints the one to work on, or nothing:

  * open, in this repository (not a fork), authored by the release App or by dependabot
  * authored by the release App: named like release tooling output (branch `release/*` or a
    `signatures:` title), and reviewed by an agent session - mode `review`
  * authored by dependabot: on a `dependabot/*` branch, and decided by the deterministic pin check
    instead of a session - mode `machine`, because a version bump needs a rule, not a judgement
  * its `gate` check has concluded: `success` gives mode `review` (or `merge`, below), and `failure`
    gives mode `gate` - the work on that pull request is the gate itself
  * either it has no `agent-review` verdict yet, or it has a passing one and the merge did not happen
    (mode `merge`) - a pass whose merge failed at the session's death is otherwise stranded for ever,
    because nothing else looks at it

A failing verdict is re-workable, but not on every tick: any pull request whose last verdict failed
within `--backoff-minutes` is skipped, whether that verdict came from a session or from the machine
check. Skipping only the `review` mode was a bug - the queue stops at the lowest eligible number, so
one refused bump parked forever at the front of the queue also starved every pull request behind it.

A red gate is work, not a reason to look away (friction-236, #209, 2026-12-27)
-------------------------------------------------------------------------------
The rule used to read "its `gate` check concluded success - there is no point reviewing a red tree",
and for a release pull request that left the red gate with no owner. A red gate is repaired by stage 3
of a review session - fix in the private tree, `bin/publish-public.sh --branch <head branch>`,
`bin/publish-review.py --head <packet sha>` - and stage 3 only runs on a pull request this queue names.
#209 sat seven hours on head `f799dc72` with `gate=failure` while the repair already existed in private
(`f8db05fe`), because `bin/publish-if-drift.sh` refuses to publish while a `release/cve-*` pull request
is open ("not publishing the same content past its review"), `bin/close-published-releases.py` waits
`FLEET_FILTER_RELEASE_STALE_HOURS=24`, and the goal `pr-verdicts` counts a red gate as a violation
(`bin/goals.py`: "gate is red on #209") that nothing was willing to fix.

So the two halves of the old rule are split, because only one of them was right:

  * a gate that *concluded* `failure` is work - mode `gate`. It cannot be mode `merge`: a pass on a red
    gate is refused by `bin/publish-review.py --merge-only` (`cannot merge: ... gate=failure`), so
    offering `merge` there would spend the tick on a refusal. It is the same session path as `review`
    and it honours the same grace and backoff timers, which is what keeps a gate nobody can fix from
    buying a full session on every tick.
  * a gate with no conclusion yet (queued, in progress, or absent) is waited on - a verdict on a tree CI
    has not finished with is a guess, and waiting costs nothing. That is the same answer
    `bin/publish-review.py` gives with exit 4 and `--wait`.

Nothing here merges anything: merging needs a verdict, and a verdict comes from a reviewer or from the
deterministic check, never from this script.

One pull request, asked directly
--------------------------------

`--verdict-of PR` answers a different question - what is the `agent-review` conclusion on this pull
request's head - and exits 0 with the conclusion, 1 when there is none, and 2 when the read cannot be
answered. The review worker's post-session check needs that question: the queue's own answer cannot
say whether a pull request it did not name has a verdict, because a pull request is absent from the
queue for four reasons and only one of them is "it has one".
"""

import argparse
import datetime
import json
import os
import re
import time
import subprocess
import sys
import urllib.request

REPO = "17-of-12/fleet-filter"
API = "https://api.github.com/repos/" + REPO


def token():
    """Mint a fresh installation token; a stale file is the failure this avoids."""
    minter = os.path.join(os.path.dirname(os.path.abspath(__file__)), "github-token.py")
    if not os.path.exists(minter):
        # The minter is excluded from the published tree, so its absence is the normal state there and
        # must not fall through as a FileNotFoundError with exit 1 - which means "no pull request is
        # eligible". Same exit 2 as a mint that fails, like bin/digest.py and bin/ops-watch.py do.
        print("prs-needing-review: cannot mint a token: no minter at " + minter, file=sys.stderr)
        sys.exit(2)
    out = subprocess.run([minter], capture_output=True, text=True)
    if out.returncode != 0:
        # Exit 2, not 1: exit 1 means "no pull request is eligible", which the caller treats as a
        # quiet tick. A token that cannot be minted is the opposite of quiet, and conflating the two
        # let a day-long credential outage read as an empty queue.
        print("prs-needing-review: cannot mint a token: " + out.stderr.strip(), file=sys.stderr)
        sys.exit(2)
    return out.stdout.strip()


def get(path, value):
    """GET a JSON endpoint with the installation token; exit 2 when the read itself cannot be answered.

    A read that failed is not a read that returned nothing. Exit 1 is what pr-review-worker.sh reads
    as "no pull request needs attention", so an unhandled URLError here let an API outage pass for an
    empty queue - the invisibility the --claim contract added in the same change exists to end. token()
    already exits 2 for the credential half; this is the network half of the same contract.
    """
    request = urllib.request.Request(API + path, headers={
        "Authorization": "Bearer " + value, "Accept": "application/vnd.github+json",
        "User-Agent": "fleet-filter"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return json.load(response)
    except Exception as problem:
        raise RuntimeError("cannot read %s: %s" % (path, problem))


def get_all_pages(path, value, limit=5):
    """Every page of a list endpoint, so an old pull request cannot hide behind the page size."""
    items, separator = [], "&" if "?" in path else "?"
    for page in range(1, limit + 1):
        chunk = get("%s%spage=%d" % (path, separator, page), value)
        if not chunk:
            break
        items.extend(chunk)
        if len(chunk) < 100:
            break
    return items


BOT = "pragma-17of12[bot]"
REPO = "17-of-12/fleet-filter"


DEPENDABOT = "dependabot[bot]"


def classify(pull, state):
    """Whether this pull request may enter the unattended review queue, in which mode, and why not.

    The branch-name prefix is a label anyone can type, and a public repository accepts pull requests
    from forks. Since the review session runs with write tools and can mint an App token, a pull
    request from outside must never reach it - the gate passing is not provenance. So the rule is the
    two properties a fork cannot forge: the head repository is this one, and the author is the release
    App or dependabot. Anyone else, including a person with write access, is refused.

    The four modes are `review` (a session owes this head a verdict), `merge` (a pass exists and only
    the merge is missing), `machine` (the deterministic pin check decides a dependabot bump) and
    `gate` (the gate is red; see the module docstring - friction-236).
    """
    head = (pull.get("head") or {}).get("repo") or {}
    author = (pull.get("user") or {}).get("login")
    if head.get("full_name") != REPO:
        return False, "head is %s, not %s (fork or external branch)" % (
            head.get("full_name") or "an unknown repository", REPO)
    if author not in (BOT, DEPENDABOT):
        return False, "author is %s, not the release App" % author
    branch = (pull.get("head") or {}).get("ref") or ""
    title = pull.get("title") or ""
    if author == DEPENDABOT:
        # A version bump is a mechanical change: the gate and a pin-only diff decide it, not a review
        # session. Mode `machine` runs that check and posts the verdict without an agent.
        if not branch.startswith("dependabot/"):
            return False, "dependabot PR without a dependabot branch"
        gate = (state.get("gate") or (None, None))[0]
        if gate != "success":
            return False, "gate is %s" % (gate or "missing")
        verdict = (state.get("agent-review") or (None, None))[0]
        if verdict == "success":
            return True, "merge"
        if verdict == "failure":
            # The machine check has already answered this head: it is a deterministic rule over a
            # pin-only diff, and running it again on the same head says the same thing. #146 was
            # re-selected every 30 minutes for hours on 2026-12-16 - and being the lowest number in
            # the queue it starved the release pull request behind it (151) all evening. A session, or
            # dependabot pushing a new head, brings it back: a new head has no verdict yet.
            return False, "the machine check refused this bump; a session or a new head is needed"
        return True, "machine"
    if not (branch.startswith("release/") or title.startswith("signatures:")):
        return False, "not named like release tooling"
    gate = (state.get("gate") or (None, None))[0]
    if gate == "failure":
        # A gate that concluded `failure` is work, not a reason to look away (friction-236): the
        # repair is stage 3 of a session, and stage 3 only runs on a pull request this queue names.
        # Checked before the verdict on purpose - a pass with a red gate is not mode `merge`, because
        # `bin/publish-review.py --merge-only` refuses to merge it (`cannot merge: gate=failure`) and
        # a mode that always ends in a refusal is a tick spent proving the queue is awake.
        return True, "gate"
    if gate != "success":
        # No conclusion yet: queued, running, or no gate run at all. Waiting costs nothing, and a
        # verdict read off a tree CI has not finished checking is a guess - the same reason
        # `bin/publish-review.py` answers `not mergeable yet` rather than merging an unfinished check.
        return False, "gate is %s" % (gate or "missing")
    verdict, finished = state.get("agent-review") or (None, None)
    if verdict == "success":
        return True, "merge"          # a pass with no merge: finish it, do not review again
    return True, "review"


def run_rank(run):
    """Ordering key for the runs of one check name: a run still going outranks every finished one.

    Ranking by `completed_at` alone is the defect it replaces. An in-progress run has no completion
    time, so it sorted as older than everything else and a re-triggered check read as the verdict
    before it: a new run that is going to fail read as the previous success, and a pull request whose
    verdict is being re-decided was handed mode `merge` on a pass that no longer stands. `started_at`
    is present on every run the API has queued, so it orders the concluded ones the way the API's own
    history does; the liveness flag in front of it puts a live run ahead of all of them, whatever its
    start time says.
    """
    live = 0 if run.get("completed_at") else 1
    return (live, run.get("started_at") or "", run.get("completed_at") or "")


def checks(sha, value):
    """The check runs on a commit, keyed by name, as (conclusion, completed_at) of the newest one.

    Newest per name, by the rank above rather than by position: the API's ordering is not something
    this may depend on, and a stale PASS masking a newer FAIL is exactly the mistake it would cause.
    A run that has not concluded yet is that newest run, and its conclusion is None - which is the
    honest answer: nothing has failed yet, and nothing has passed either.
    """
    payload = get("/commits/%s/check-runs" % sha, value)
    newest = {}
    for run in payload.get("check_runs", []):
        name = run.get("name")
        rank = run_rank(run)
        if name not in newest or rank > newest[name][0]:
            newest[name] = (rank, (run.get("conclusion"), run.get("completed_at")))
    return {name: pair for name, (_rank, pair) in newest.items()}


# How far back the post-session check walks when the head carries no verdict. A review is allowed to
# pin its verdict to the commit it read rather than the branch tip (`publish-review.py --head`, and the
# review prompt tells the session to), so a fix pushed during the review leaves the verdict on an
# ancestor and the tip clean. Thirty commits is far more than a release pull request carries and far
# fewer API calls than an unbounded walk of somebody else's branch.
VERDICT_SCAN = 30


def verdict_of(pr_number, value):
    """The `agent-review` conclusion on this pull request, or None when there is none.

    Raises RuntimeError when either read cannot be answered, which is the caller's "could not look"
    and never an empty answer: the two are opposite, and the worker's alarm depends on telling them
    apart. The same `checks()` ranking the queue uses answers this, so a run still in progress reads
    as no conclusion here too rather than as the verdict it is replacing.

    The head is asked first and is where the answer normally is. When it carries no verdict the pull
    request's own commits are walked, newest first and up to VERDICT_SCAN of them: a verdict pinned to
    the commit the review read survives a fix the session pushed afterwards, and reading "no verdict
    on the tip" as "the session wrote nothing" would fail a release that finished.
    """
    pull = get("/pulls/%s" % pr_number, value)
    head = ((pull or {}).get("head") or {}).get("sha") or ""
    if not head:
        raise RuntimeError("pull request %s names no head commit" % pr_number)
    conclusion = (checks(head, value).get("agent-review") or (None, None))[0]
    if conclusion:
        return conclusion
    commits = get("/pulls/%s/commits?per_page=100" % pr_number, value)
    if not isinstance(commits, list):
        raise RuntimeError("pull request %s answered no commit list" % pr_number)
    for commit in reversed(commits[-VERDICT_SCAN:]):
        sha = (commit or {}).get("sha") or ""
        if not sha or sha == head:
            continue
        found = (checks(sha, value).get("agent-review") or (None, None))[0]
        if found:
            return found
    return None


def verdict_status(pr_number, value):
    """0 with the conclusion, 1 when this pull request has no verdict, 2 when it cannot be looked up.

    The worker's post-session question has three answers and it used to treat two of them as
    success: a session that wrote no verdict, and a verdict that could not be read. Both are failures
    of the release, and a check that cannot fail is not a check.
    """
    try:
        conclusion = verdict_of(pr_number, value)
    except Exception as problem:
        print("prs-needing-review: cannot read the verdict of pull request %s: %s" % (pr_number,
                                                                                    problem),
              file=sys.stderr)
        return 2
    if not conclusion:
        print("prs-needing-review: pull request %s has no agent-review verdict" % pr_number,
              file=sys.stderr)
        return 1
    print(conclusion)
    return 0


def recent_failure(verdict, backoff_minutes):
    """Whether the last verdict failed too recently to try again.

    A FAIL is re-workable, but the timer is ten minutes: without this, a review that keeps failing
    spends a full agent session every tick. The backoff is per pull request and stateless - the check
    run's own completion time is the record.
    """
    conclusion, finished = verdict or (None, None)
    if conclusion != "failure" or not finished:
        return False
    try:
        when = datetime.datetime.fromisoformat(finished.replace("Z", "+00:00"))
    except ValueError:
        return False
    age = (datetime.datetime.now(datetime.timezone.utc) - when).total_seconds()
    return age < backoff_minutes * 60


def age_minutes(sha, token):
    """Minutes since a commit was authored, or None when it cannot be read.

    This read is optional: the caller treats None as "not young" and moves on. get() exits 2 when the
    API cannot be answered, and SystemExit is not an Exception, so catching Exception alone would turn
    an unknown age into a failed run - which is exactly how the first re-publish of #79 turned the gate
    red. The run fails on the reads that decide something (the pull request list, the token), not on a
    timestamp used only to skip a pull request that is still being worked.
    """
    try:
        commit = get("/commits/" + sha, token)
        return (time.time() - parse(commit["commit"]["author"]["date"])) / 60.0
    except (Exception, SystemExit):
        return None


def parse(iso):
    """Parse an ISO-8601 timestamp with a trailing Z."""
    import datetime
    return datetime.datetime.strptime(iso.replace("Z", "+0000"), "%Y-%m-%dT%H:%M:%S%z").timestamp()


def claim(pull_number, take):
    """Whether this lane may work the pull request; with `take`, record the claim.

    A file per pull request under the state directory, removed by the review worker when it finishes.
    Not a distributed lock: this loop has two lanes on one host, and a claim that goes stale is removed
    by age rather than by an owner who may never come back.
    """
    directory = (os.environ.get("FLEET_FILTER_STATE") or "/var/lib/fleet-filter") + "/review-claims"
    path = os.path.join(directory, str(pull_number))
    fresh = 90 * 60
    try:
        if os.path.exists(path) and (time.time() - os.path.getmtime(path)) < fresh:
            return False
        # A claim older than `fresh` is nobody's: the session that took it is gone. It has to be removed
        # before O_EXCL can succeed, or a dead claim blocks the pull request for ever - #88 sat
        # unselectable for six hours behind a claim from a session that had ended.
        if os.path.exists(path):
            try:
                os.unlink(path)
            except OSError:
                pass
        if take:
            os.makedirs(directory, exist_ok=True)
            # exists() and the write are two calls, so two lanes on this host could both see no file
            # and both claim the same pull request - and the first to finish rm -f's a claim the other
            # just wrote. O_EXCL makes the loser fail instead of overwriting, and losing is what
            # "claimed" means.
            try:
                handle = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                return False
            with os.fdopen(handle, "w") as writer:
                writer.write(str(os.getpid()))
    except OSError as problem:
        # A state directory we cannot write is "could not look", not "nothing to do": exit 1 is what
        # the worker reads as an empty queue, so the lane would go quiet without ever saying why.
        if not take:
            return True
        print("prs-needing-review: cannot claim pull request %s: %s" % (pull_number, problem),
              file=sys.stderr)
        sys.exit(2)
    return True


def lifecycle_state(pull, state_dir=None):
    """The lifecycle record's state for the CVE this pull request names, or '' when there is none.

    Read from the loop's own state directory (FLEET_FILTER_STATE, default /var/lib/fleet-filter). An
    absent or unreadable record is an empty answer, never a reason to skip: the rule that reads this
    is about leftovers the loop has already published, not about hiding a pull request it cannot see.
    """
    text = ""
    for field in ((pull.get("title") or ""), ((pull.get("head") or {}).get("ref") or "")):
        found = re.search(r"CVE-\d{4}-\d+", field, re.I)
        if found:
            text = found.group(0).upper()
            break
    if not text:
        return ""
    directory = state_dir or os.environ.get("FLEET_FILTER_STATE") or "/var/lib/fleet-filter"
    try:
        with open(os.path.join(directory, "lifecycle", text + ".json")) as handle:
            return (json.load(handle) or {}).get("state") or ""
    except (OSError, ValueError):
        return ""


def main(argv=None):
    """CLI entry point: print a pull request number, and why, or nothing."""
    parser = argparse.ArgumentParser(description="Print the oldest release PR needing a verdict")
    parser.add_argument("--json", action="store_true", help="print what was examined, for debugging")
    parser.add_argument("--backoff-minutes", type=int, default=30,
                        help="do not re-review a pull request whose last verdict failed this recently")
    parser.add_argument("--grace-minutes", type=int, default=25,
                        help="leave a release PR alone while the session that opened it is still live")
    parser.add_argument("--claim", action="store_true",
                        help="claim the chosen pull request so a second lane cannot take it too")
    parser.add_argument("--verdict-of", type=int, metavar="PR",
                        help="print this pull request's agent-review conclusion, from its head or from "
                             "the commit its review was pinned to; 0 has one, 1 has none, 2 could not "
                             "look")
    args = parser.parse_args(argv)

    value = token()
    if args.verdict_of is not None:
        # The single-pull-request mode. It is answered before the queue is listed at all: no pull
        # request list, no per-commit reads, and no claim - the question is about one number.
        return verdict_status(args.verdict_of, value)
    try:
        pulls = get_all_pages("/pulls?state=open&per_page=100", value)
    except Exception as problem:
        # Same rule as the token: a network or API failure is "could not look", never "nothing found".
        print("prs-needing-review: cannot list pull requests: %s" % problem, file=sys.stderr)
        return 2
    examined = []
    for pull in sorted(pulls, key=lambda p: p["number"]):
        branch = pull["head"]["ref"]
        try:
            state = checks(pull["head"]["sha"], value)
        except Exception as problem:
            print("prs-needing-review: cannot read checks for #%d: %s" % (pull["number"], problem),
                  file=sys.stderr)
            return 2
        eligible, why = classify(pull, state)
        # A release pull request whose CVE the record already reads published is a leftover: another
        # export published the work first, so its base has moved and no verdict can be recorded against
        # it (publish-review exits 3; recut-pr refuses a branch main already carries). Selected, it
        # spends a full session and is picked again on the next pass - #169 on 2026-12-21. The drift
        # lane closes these (bin/close-published-releases.py); the queue must not work on them mean-
        # while.
        if eligible and lifecycle_state(pull) == "published":
            eligible, why = False, "already published: the lifecycle record for this CVE reads published"
        entry = {"number": pull["number"], "branch": branch,
                 "gate": (state.get("gate") or (None, None))[0],
                 "agent_review": (state.get("agent-review") or (None, None))[0],
                 "eligible": eligible, "why": why}
        examined.append(entry)
        if not eligible:
            continue
        # The worker session reviews and merges its own release. A timer that selects the same PR
        # before that session finishes spends a second full review, and its re-cut can close a PR that
        # already merged. Younger than the grace period means "the session that opened it is still
        # around"; the claim file covers the rest of the window.
        head_age = age_minutes(pull["head"]["sha"], value)
        if why != "merge" and head_age is not None and head_age < args.grace_minutes:
            entry["why"] = "young"
            continue
        # `merge` is exempt: there is nothing to redo there, only the merge to finish. Every mode that
        # would spend work again - a session or the machine check - honours the timer.
        if why != "merge" and recent_failure(state.get("agent-review"), args.backoff_minutes):
            entry["why"] = "separate"
            continue
        # Claim last, once the pull request is actually chosen. Claiming before the backoff rule wrote
        # a claim file for every rejected candidate, and only the selected one is ever released, so a
        # rejected pull request stayed unselectable for the whole 90-minute stale window.
        if not claim(pull["number"], args.claim):
            entry["why"] = "claimed"
            continue
        if args.json:
            print(json.dumps(entry))
        else:
            print("%d %s" % (pull["number"], why))
        return 0

    if args.json:
        print(json.dumps({"examined": examined, "needs_review": None}))
    return 1


if __name__ == "__main__":
    sys.exit(main())
