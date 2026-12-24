#!/usr/bin/env python3
"""Watch the release loop while nobody is looking, and record what it saw.

Why this is a timer and not a `sleep 21600` in an agent session: the session ends, the timer does not.
A watch that only exists while someone is watching is not a watch.

What it checks, per run:

  timers        every unit the loop depends on is active
  queue         work items waiting, and items parked in blocked/ (a park is the loop admitting it
                could not finish something)
  pull requests open PRs, how long each has had no verdict, and whether its gate went red
  gateway       the installed binary is the recorded build of the current gateway source - the
                source fingerprint and the binary's own hash, not an mtime, because a stale rebuild
                passes an mtime check and a store edit that changes no compiled source fails one
  drift         private tree vs published tree (an unpushed commit means a release is owed)
  disk          the run directories and logs are not filling the disk

It repairs the one thing that is safe to repair unattended - an inactive unit it manages - and writes
everything else to a log for a session to read. A watcher that "fixes" what it does not understand is
how a quiet failure becomes a loud one.

Usage:
    ops-watch.py                 # check, print, append to the log
    ops-watch.py --no-log        # check and print only
"""

import argparse
import base64
import importlib.util
import calendar
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

# Installed copies live in /usr/local/sbin, where `dirname/..` is /usr/local and every path derived from
# it is wrong - the same mistake that broke the CVE worker. The unit sets FLEET_FILTER_REPO; the fallback
# is for running it from a checkout.
REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The state directory the rest of the loop writes to. Read per call, not at import: the queue path is
# derived from it, and a module-level constant is a path no test and no operator can point elsewhere.
DEFAULT_STATE = "/var/lib/fleet-filter"
# Imported, not copied. This list and the digest's had drifted to five and nine units respectively, and
# the units missing from both were the newest stages - so the watch reported "4/4 active" while the
# policy publish failed every fifteen minutes for a day.
_units_spec = importlib.util.spec_from_file_location(
    "loop_units", os.path.join(REPO, "bin", "loop-units.py"))
_loop_units = importlib.util.module_from_spec(_units_spec)
_units_spec.loader.exec_module(_loop_units)
UNITS = _loop_units.units()
# The lane facts - which timers the dispatcher owns, which scripts run a session, how long each may
# run - come from config/lanes.json through the same registry the units are generated from. A copy
# here is what let the watch scan five of nine units and call a working review lane dead.
_registry = _loop_units.registry()
_document = _registry.load()

# The session lanes' default ceilings live in their own scripts, and this reads them instead of repeating
# a number: the watch's wedge threshold used to be a hardcoded 120 minutes while bin/pr-review-worker.sh
# runs a session for up to 180 and bin/cve-worker.sh for up to 240, so a review that was working - and
# therefore updating nothing - was reported as wedged. A threshold below the ceiling it is meant to sit
# outside is a monitor that fires on the loop doing its job. The lane list and the fallback are the
# registry's, so a new session script is read without a second edit here.
SESSION_LANES = tuple(dict.fromkeys(
    os.path.basename(session["script"])
    for lane in _document.values() for session in lane["sessions"]))
CEILING_PATTERN = re.compile(
    r'^(?:TIMEOUT="\$\{[A-Z_]+:-|SESSION_TIMEOUT = int\(os\.environ\.get\("FLEET_FILTER_UNSTICK_TIMEOUT", ")(\d+)',
    re.M)
# Used only when no lane script can be read at all - an installed copy with no checkout behind it. It is
# the longest ceiling the registry declares, so the fallback cannot under-report either.
FALLBACK_CEILING_SECONDS = max(
    [session["seconds"] for lane in _document.values() for session in lane["sessions"]] or [0])
# How far past the longest ceiling a pull request may sit idle: the session has to finish, write its
# verdict and let the next tick pick the pull request up before "nothing on it" means anything.
WEDGE_MARGIN_MINUTES = 60


def state_dir():
    """$FLEET_FILTER_STATE, read per call so one test can point one run at a scratch tree."""
    return os.environ.get("FLEET_FILTER_STATE") or DEFAULT_STATE


def queue_dir():
    """The work queue this run measures: $FLEET_FILTER_QUEUE, else $FLEET_FILTER_STATE/workqueue.

    The path used to be a module constant, `/var/lib/fleet-filter/workqueue`, so a run with
    FLEET_FILTER_QUEUE set watched the production directory instead - and reported a queue the loop it
    was watching never wrote to.
    """
    return os.environ.get("FLEET_FILTER_QUEUE") or os.path.join(state_dir(), "workqueue")


def longest_session_minutes():
    """The longest default session ceiling any lane ships, in minutes.

    Read from the lane scripts so the threshold and the ceilings cannot drift apart, which is exactly
    what happened when both were literals in two files: 120 against a 180-minute review. A lane script
    that cannot be read is skipped; when none can be read the longest shipped ceiling is assumed.
    """
    longest = 0
    for name in SESSION_LANES:
        try:
            with open(os.path.join(REPO, "bin", name)) as handle:
                found = CEILING_PATTERN.search(handle.read())
        except OSError:
            continue
        if found:
            longest = max(longest, int(found.group(1)))
    return (longest or FALLBACK_CEILING_SECONDS) // 60


# A pull request with a green gate and no verdict for longer than this means the review loop is behind
# or stuck. It has to exceed the longest session a lane may run, because a session that is working
# updates nothing and must not be mistaken for a stalled one.
WEDGED_MINUTES = longest_session_minutes() + WEDGE_MARGIN_MINUTES
# The installed binary the watch verifies, and the message a run prints when it has no artifact
# record to compare against. The message is a constant because the caller filters exactly this
# string out of the problems list: unverified is printed so the log says what was not checked, but
# it must not light ATTENTION.
GATEWAY_BINARY = "/usr/local/bin/fleet-filter-gateway"
GATEWAY_UNVERIFIED = "no artifact record to compare"


def api(path):
    """One GitHub API call with a freshly minted token."""
    minter = os.path.join(REPO, "bin", "github-token.py")
    if not os.path.exists(minter):
        # The minter is not published (it carries the App's identifiers). Absence is "cannot ask", which
        # the caller already reports as an unknown rather than as an empty result.
        raise RuntimeError("no token minter at %s" % minter)
    out = subprocess.run([minter], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError("cannot mint a token: " + out.stderr.strip())
    request = urllib.request.Request(
        "https://api.github.com/repos/17-of-12/fleet-filter" + path,
        headers={"Authorization": "Bearer " + out.stdout.strip(),
                 "Accept": "application/vnd.github+json", "User-Agent": "ops-watch"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def systemctl(*args):
    """Run systemctl and return its output."""
    return subprocess.run(["systemctl"] + list(args), capture_output=True, text=True).stdout.strip()


def unit_state(unit):
    """The unit's state as systemd reports it, or "unknown" when it prints nothing.

    `systemctl is-active` exits 3 for an inactive unit, which is an answer rather than a failed read: the
    exit status is deliberately ignored and the printed word is the measurement. Every finding names
    this word, because a message that says "%s is not active" without it is an assertion about a state
    nobody read - which is how a watch reports a running timer as dead.
    """
    return systemctl("is-active", unit) or "unknown"


def start_unit(unit):
    """Start one unit without a password prompt, and say whether the start was accepted."""
    return subprocess.run(["sudo", "-n", "systemctl", "start", unit],
                          capture_output=True).returncode == 0


# The dispatcher's lanes. Their timers are installed but not enabled on purpose: one scheduler owns the
# checkout. Watching the timer instead of the dispatcher reported six dead units on a working loop, which
# is the alarm-fatigue that makes the real one invisible. Read from the registry, where the lane says so.
DISPATCH_DRIVEN = _registry.dispatch_driven()


def check_timers():
    """Which managed timers are not active, and start them once.

    `is-active` cannot tell a unit someone stopped on purpose from one that died, which is why the
    list is closed to the units this project owns and why the only repair attempted is a start. A timer
    the dispatcher owns is judged by the dispatcher: the lane runs when the work order says so, not on
    its own clock.
    """
    findings, repaired = [], []
    dispatch_state = unit_state("fleet-filter-dispatch.timer")
    for unit in UNITS:
        state = unit_state(unit)
        if state == "active":
            continue
        if unit in DISPATCH_DRIVEN:
            # Judged by the dispatcher, and reported only when both halves are measured not active: the
            # line used to assert the lane's own state while reading only the dispatcher's.
            if dispatch_state == "active":
                continue
            findings.append("%s is %s and neither is the dispatcher (%s)"
                            % (unit, state, dispatch_state))
            continue
        findings.append("%s is %s" % (unit, state))
        if start_unit(unit):
            repaired.append(unit)
    return findings, repaired


def check_queue():
    """Work waiting, and work the loop parked, from the queue this run is configured to watch."""
    queue = queue_dir()
    waiting = [f for f in os.listdir(queue) if f.endswith(".json")] if os.path.isdir(queue) else []
    blocked_dir = os.path.join(queue, "blocked")
    blocked = [f for f in os.listdir(blocked_dir) if f.endswith(".json")] if os.path.isdir(blocked_dir) else []
    return waiting, blocked


def check_pulls():
    """Open pull requests, and the ones that have waited too long without a verdict."""
    stale = []
    for pull in api("/pulls?state=open&per_page=50"):
        # calendar.timegm, not time.mktime: the API answers in UTC and mktime would read the stamp as
        # local time, so the age of a PR would carry the host's UTC offset.
        opened = calendar.timegm(time.strptime(pull["created_at"], "%Y-%m-%dT%H:%M:%SZ"))
        # The wedge threshold is measured from the last activity, not from opening: a pull request
        # that was reviewed five minutes ago is not waiting on an agent for a week. `open` in the
        # message is still the age since it was opened, which is the number the report quotes.
        last = calendar.timegm(time.strptime(
            pull.get("updated_at") or pull["created_at"], "%Y-%m-%dT%H:%M:%SZ"))
        age_hours = (time.time() - opened) / 3600
        idle_hours = (time.time() - last) / 3600
        checks = api("/commits/%s/check-runs?per_page=100"
                     % pull["head"]["sha"]).get("check_runs", [])
        verdict = next((c for c in checks if c["name"] == "agent-review"), None)
        gate = next((c for c in checks if c["name"] == "gate"), None)
        if gate and gate.get("conclusion") == "failure":
            stale.append("#%d gate is red" % pull["number"])
        elif verdict is None and idle_hours * 60 > WEDGED_MINUTES:
            stale.append("#%d open %.1fh, nothing on it for %.1fh, no verdict"
                         % (pull["number"], age_hours, idle_hours))
    return stale


def check_drift():
    """Commits in the private tree that the published tree does not have, or None if unmeasurable."""
    fetch = subprocess.run(["git", "-C", REPO, "fetch", "--quiet", "origin"],
                           capture_output=True, text=True)
    if fetch.returncode != 0:
        # A failed fetch leaves origin/main where it was, so rev-list still succeeds and returns a
        # plausible count for a remote we never read. An old number is not a measurement either.
        return None
    out = subprocess.run(["git", "-C", REPO, "rev-list", "--count", "origin/main..HEAD"],
                         capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip().isdigit():
        return None
    return int(out.stdout.strip())


def gateway_findings(expected, recorded, fingerprint_error=None):
    """Compare the source fingerprint against the fingerprint the newest artifact record holds.

    Pure on purpose: the watch's gateway check is only a subprocess and a directory walk around
    this comparison, so the comparison itself is testable without a binary or an artifact tree.
    Returns the list of problem strings, empty when the two fingerprints agree. A mismatch is one
    finding naming both short hashes; a missing record is the unverified marker the caller prints
    but does not count as a problem; a fingerprint that could not be computed is a finding that
    says so, with the tool's own reason when it has one.
    """
    if expected is None:
        message = "the gateway source fingerprint could not be computed, so the installed binary cannot be verified"
        if fingerprint_error:
            message += " (%s)" % fingerprint_error
        return [message]
    if recorded is None:
        return [GATEWAY_UNVERIFIED]
    if expected == recorded:
        return []
    return ["installed gateway was built from source %s, current source is %s - run "
            "bin/rebuild-gateway.sh, install dist/fleet-filter-gateway as %s, then "
            "bin/record-gateway-install.sh" % (recorded[:8], expected[:8], GATEWAY_BINARY)]


# Two record shapes exist: bin/build-gateway.sh writes `source_sha256` into flat artifact files, and a
# per-build directory layout would write `fingerprint`. Both are read, because a check that recognises
# only the shape nobody writes reports "unverified" for ever and looks healthy doing it.
FINGERPRINT_KEYS = ("fingerprint", "source_sha256")
# The hash of the installed file itself, recorded next to the source fingerprint by bin/
# record-gateway-install.sh. Written since then and never read until now: the fingerprint proves
# which source a build came from, only the hash proves the file on disk is the recorded file.
BINARY_HASH_KEYS = ("binary_sha256",)


def _record_json_field(path, keys):
    """The first non-empty string field among keys in the JSON object at path, or None.

    One loader behind every artifact read: a file that is unreadable, is not JSON, or is not an
    object returns None instead of raising, so one bad file cannot stop a check.
    """
    try:
        with open(path, "r") as handle:
            record = json.load(handle)
    except (IOError, OSError, ValueError):
        return None
    if not isinstance(record, dict):
        return None
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _artifact_record_fingerprint_file(path):
    """The fingerprint in one artifact JSON file, or None when it has none of the known fields."""
    return _record_json_field(path, FINGERPRINT_KEYS)


def _newest_json_field(directory, keys):
    """The field among keys held by the newest .json file inside one directory, or None.

    An artifact record is a .json file holding a non-empty string field; files that are unreadable,
    not JSON objects, or missing the field are skipped rather than raised, so one bad file in the
    directory cannot stop the watch.
    """
    newest = None  # (mtime, value)
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return None
    for name in names:
        path = os.path.join(directory, name)
        if not name.endswith(".json") or not os.path.isfile(path):
            continue
        value = _record_json_field(path, keys)
        if not value:
            continue
        stamp = os.stat(path).st_mtime
        if newest is None or stamp > newest[0]:
            newest = (stamp, value)
    return newest[1] if newest is not None else None


def _artifact_record_fingerprint(directory):
    """Return the fingerprint field of the newest artifact JSON in one build directory, or None."""
    return _newest_json_field(directory, FINGERPRINT_KEYS)


def _recorded_gateway_field(artifacts_dir, keys):
    """The field among keys held by the newest artifact record under artifacts_dir, or None.

    Both record layouts are read from here: the flat .json files at the top level, which are the
    shape bin/build-gateway.sh and bin/record-gateway-install.sh actually write, and one directory
    per build with the JSON inside it, ranked by directory mtime. Skipping the flat files was why
    this reported "no artifact record" on a tree full of them, and a check that only recognises the
    shape nobody writes looks healthy while doing nothing.
    """
    if not os.path.isdir(artifacts_dir):
        return None
    newest = None  # (mtime, value)
    for name in sorted(os.listdir(artifacts_dir)):
        path = os.path.join(artifacts_dir, name)
        if os.path.isdir(path):
            value = _newest_json_field(path, keys)
        elif name.endswith(".json"):
            value = _record_json_field(path, keys)
        else:
            continue
        if not value:
            continue
        stamp = os.stat(path).st_mtime
        if newest is None or stamp > newest[0]:
            newest = (stamp, value)
    return newest[1] if newest is not None else None


def _recorded_gateway_fingerprint(artifacts_dir=None):
    """Return the fingerprint the newest artifact record under data/artifacts/ holds, or None.

    The newest record is the newest directory that contains an artifact JSON with a `fingerprint`
    field, newest by directory mtime - that is the build the current deployment came from,
    whatever its name. No such directory means the repo has nothing to compare against, which the
    caller reports as unverified rather than as a failure.
    """
    return _recorded_gateway_field(
        os.path.join(REPO, "data", "artifacts") if artifacts_dir is None else artifacts_dir,
        FINGERPRINT_KEYS)


def _recorded_gateway_binary_hash(artifacts_dir=None):
    """Return the binary_sha256 the newest artifact record under data/artifacts/ holds, or None.

    A record written before bin/record-gateway-install.sh began recording a hash has no such field;
    that is nothing to compare rather than a mismatch, so it produces no finding.
    """
    return _recorded_gateway_field(
        os.path.join(REPO, "data", "artifacts") if artifacts_dir is None else artifacts_dir,
        BINARY_HASH_KEYS)


def _file_sha256(path):
    """The sha256 hex of a file's contents, or None when it cannot be read."""
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 16), b""):
                digest.update(chunk)
    except (IOError, OSError):
        return None
    return digest.hexdigest()


def binary_hash_findings(actual, recorded):
    """Compare the installed binary's hash with the hash its artifact record holds. Pure.

    The fingerprint answers "which source was this built from"; only the hash answers "is the file
    on disk the file that was recorded". Without it, a binary swapped or reinstalled under an
    unchanged source tree reads as a match. A record with no hash is nothing to compare, so it is
    not a finding; a recorded file that cannot be read is.
    """
    if recorded is None:
        return []
    if actual is None:
        return ["the installed gateway at %s cannot be read, so its recorded hash cannot be checked"
                % GATEWAY_BINARY]
    if actual == recorded:
        return []
    return ["the installed gateway hashes %s but its artifact record says %s - the file was replaced "
            "without being re-recorded; install dist/fleet-filter-gateway (rebuilt with "
            "bin/rebuild-gateway.sh if the source moved) as %s, then run "
            "bin/record-gateway-install.sh" % (actual[:8], recorded[:8], GATEWAY_BINARY)]


def _current_gateway_fingerprint():
    """Return (fingerprint, reason): the fingerprint of the gateway source now, or why it failed.

    Runs bin/gateway-source-fingerprint.py against this repo's gateway tree and captures its
    stdout. The pair is (None, reason) when the tool cannot run, times out, or prints nothing:
    the caller reports that as a check failure, because a source that cannot be fingerprinted
    leaves the installed binary unverifiable, and an unverifiable check must not read as a pass.
    """
    tool = os.path.join(REPO, "bin", "gateway-source-fingerprint.py")
    try:
        out = subprocess.run([sys.executable, tool, os.path.join(REPO, "gateway")],
                             capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as error:
        return None, "the fingerprint tool did not run: %s" % error
    if out.returncode != 0 or not out.stdout.strip():
        return None, (out.stderr or out.stdout or "exited %d" % out.returncode).strip()
    return out.stdout.strip(), None


def check_gateway_binary(artifacts_dir=None, binary_path=None):
    """Whether the installed gateway is the recorded build of the current gateway source.

    The mtime comparison this used to do answered the wrong question: a binary rebuilt today from
    a stale checkout passed it, and a store edit that changed no compiled source failed it. Both
    halves of the right question are content - the fingerprint of the source now (bin/
    gateway-source-fingerprint.py) and the fingerprint the newest artifact record under
    data/artifacts/ recorded for the installed build - and the record also names the hash of the
    binary it was written for, so the installed file is hashed against it too. Checking only the
    source left the installed file unchecked: any binary under an unchanged source passed.
    Returns the list of problem strings, empty when everything agrees or nothing is installed.
    """
    binary_path = binary_path or GATEWAY_BINARY
    if not os.path.exists(binary_path):
        return []
    artifacts_dir = artifacts_dir or os.path.join(REPO, "data", "artifacts")
    expected, error = _current_gateway_fingerprint()
    findings = gateway_findings(expected, _recorded_gateway_fingerprint(artifacts_dir), error)
    findings += binary_hash_findings(_file_sha256(binary_path),
                                     _recorded_gateway_binary_hash(artifacts_dir))
    return findings


def parse_published_stamp(text):
    """The private commit named in a `.published-tree` stamp, or None when the stamp cannot name one.

    The exporter writes three lines into every export, and the second is `Private commit: <sha>`. That
    line is the only thing that says which private commit the public tree was built from, so the lag
    between the two trees is a rev-list against it - no export build, and no second copy of the
    publish rule inside the watcher.
    """
    if not text:
        return None
    match = re.search(r"^Private commit:\s*([0-9a-f]{40})\s*$", text, re.M)
    return match.group(1) if match else None


def check_public_lag():
    """(commits, sha) that public main is behind this checkout, or None when unmeasurable.

    `check_drift` above answers a different question: it counts commits the *private* remote does not
    have. On 2026-12-12 04:15Z that line read `0` while six paths awaited publication, because a
    commit pushed to origin/main is not a commit the public tree has. This reads the stamp the export
    carries and counts what came after it.
    """
    document = api("/contents/.published-tree")
    if not isinstance(document, dict) or "content" not in document:
        return None
    text = base64.b64decode(document["content"]).decode("utf-8", "replace")
    sha = parse_published_stamp(text)
    if not sha:
        return None
    out = subprocess.run(["git", "-C", REPO, "rev-list", "--count", "%s..HEAD" % sha],
                         capture_output=True, text=True)
    if out.returncode != 0 or not out.stdout.strip().isdigit():
        return None
    return int(out.stdout.strip()), sha


def check_lifecycle():
    """(claims the public tree contradicts, records that are behind it) - two different answers.

    `bin/loop-state.py` records intent and the public tree is the fact, but nothing compared the two:
    four records were found by hand on 2026-12-12. The two directions are not the same severity and
    must not be reported as one:

    A `published` record with no manifest on public main is a claim the tree contradicts. That is a
    fault and belongs in ATTENTION.

    A `released`/`reviewing` record whose manifest *is* public is bookkeeping debt, not a fault. The
    hourly drift publish copies the whole private tree, so content reaches public without a release
    pull request merging; eleven records sat in that shape when this check was first run, and none of
    them was a false claim. Reporting those as faults is how a watcher trains its reader to ignore it.

    A record in any other state is not read, and an API failure is raised as "cannot look" rather
    than answered as agreement.
    """
    directory = os.path.join(state_dir(), "lifecycle")
    claims, behind = [], []
    if not os.path.isdir(directory):
        return claims, behind
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(directory, name)) as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            continue
        cve, state = record.get("cve") or name[:-5], record.get("state")
        if state not in ("released", "reviewing", "published"):
            continue
        path = "/contents/lab/exploits/%s/manifest.json?ref=main" % cve
        try:
            api(path)
            present = True
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            present = False
        if state == "published" and not present:
            claims.append((cve, state, "says published but lab/exploits/%s/manifest.json is not on "
                                       "public main" % cve))
        elif state in ("released", "reviewing") and present:
            behind.append(cve)
    return claims, behind


def check_disk():
    """Free space where the run directories and logs live."""
    state = state_dir()
    usage = shutil.disk_usage(state if os.path.isdir(state) else REPO)
    return usage.free / (1024 ** 3)


def main(argv=None):
    """Check everything, print a paragraph, append it to the log."""
    parser = argparse.ArgumentParser(description="Watch the release loop")
    parser.add_argument("--no-log", action="store_true")
    args = parser.parse_args(argv)

    lines = ["== %s" % time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())]
    problems = []

    # Every check is guarded: a watch that dies because one check could not run stops reporting the
    # five it could, and a silent watcher is the failure mode this script exists to remove.
    try:
        timer_findings, repaired = check_timers()
        lines.append("timers: %d/%d active%s" % (
            len(UNITS) - len(timer_findings), len(UNITS),
            ("; started %s" % ", ".join(repaired)) if repaired else ""))
        problems += timer_findings
    except Exception as error:
        lines.append("timers: check failed (%s)" % error)
        problems.append("could not read timers: %s" % error)

    try:
        waiting, blocked = check_queue()
        lines.append("queue: %d waiting, %d blocked" % (len(waiting), len(blocked)))
        if blocked:
            problems.append("%d item(s) parked in blocked/ - the loop could not finish them"
                            % len(blocked))
    except Exception as error:
        lines.append("queue: check failed (%s)" % error)
        problems.append("could not read the work queue: %s" % error)

    try:
        pulls = check_pulls()
        lines.append("pull requests: %s" % (", ".join(pulls) if pulls else "no waits worth reporting"))
        problems += pulls
    except Exception as error:  # the watch must not die because one check could not run
        lines.append("pull requests: check failed (%s)" % error)
        problems.append("could not read pull requests: %s" % error)

    try:
        if not os.path.exists(GATEWAY_BINARY):
            lines.append("gateway binary: not installed, nothing to verify")
        else:
            binary_findings = check_gateway_binary()
            lines.append("gateway binary: %s" % (
                binary_findings[0] if binary_findings else
                "fingerprint matches the newest artifact record"))
            for finding in binary_findings:
                if finding != GATEWAY_UNVERIFIED:
                    problems.append(finding)
    except Exception as error:
        lines.append("gateway binary: check failed (%s)" % error)
        problems.append("could not check the gateway binary: %s" % error)

    try:
        drift = check_drift()
        if drift is None:
            lines.append("unpushed private commits: unknown (the measurement failed)")
            problems.append("could not measure unpushed private commits")
        else:
            lines.append("unpushed private commits: %d" % drift)
    except Exception as error:
        lines.append("unpushed private commits: check failed (%s)" % error)
        problems.append("could not measure drift: %s" % error)

    try:
        lag = check_public_lag()
        if lag is None:
            lines.append("public tree lag: unknown (the stamp could not be read)")
            problems.append("could not measure the public tree lag")
        else:
            commits, sha = lag
            lines.append("public tree lag: %d commit(s) since %.8s" % (commits, sha))
    except Exception as error:
        lines.append("public tree lag: check failed (%s)" % error)
        problems.append("could not measure the public tree lag: %s" % error)

    try:
        claims, behind = check_lifecycle()
        if claims:
            lines.append("lifecycle: %d published claim(s) the public tree contradicts" % len(claims))
            for cve, state, why in claims:
                problems.append("%s (%s): %s" % (cve, state, why))
        elif behind:
            lines.append("lifecycle: %d record(s) behind the public tree, no false claims"
                         % len(behind))
        else:
            lines.append("lifecycle: records agree with public main")
    except Exception as error:
        lines.append("lifecycle: unknown (the check could not run: %s)" % error)
        problems.append("could not compare the lifecycle records with public main: %s" % error)

    try:
        free = check_disk()
        lines.append("free space: %.1f GiB" % free)
        if free < 5:
            problems.append("low disk: %.1f GiB free" % free)
    except Exception as error:
        lines.append("free space: check failed (%s)" % error)
        problems.append("could not read disk usage: %s" % error)

    if problems:
        lines.append("ATTENTION: " + "; ".join(problems))
    else:
        lines.append("healthy")

    text = "\n".join(lines)
    print(text)
    could_run = True
    if not args.no_log:
        log = os.environ.get("FLEET_FILTER_WATCH_LOG") or os.path.join(state_dir(), "ops-watch.log")
        try:
            os.makedirs(os.path.dirname(log), exist_ok=True)
            with open(log, "a") as handle:
                handle.write(text + "\n")
        except OSError as error:
            print("ops-watch: could not write %s: %s" % (log, error), file=sys.stderr)
            could_run = False
    # The exit status says whether the watch could do its job, not what it found. Exiting 1 for a
    # finding made systemd record "Failed to start" every six hours, and the digest then reported the
    # monitor's own report as an unrecovered failure - the finding and the failure were the same line.
    # A finding still exits 0; a watch that cannot write its own log exits 1, because that is the one
    # failure systemd is meant to report. A constant 0 would have hidden it.
    return 0 if could_run else 1


if __name__ == "__main__":
    sys.exit(main())
