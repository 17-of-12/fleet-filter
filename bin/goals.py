#!/usr/bin/env python3
"""Ask whether the loop's goals are true, and for how long they have not been.

This is the measurement half of the unstick loop (bin/unstick.py is the repair half): it reads facts
from artifacts that already exist - git, the journal, leases, the GitHub API, systemctl, installed
files - and returns one of four verdicts per named goal:

  satisfied   the goal is true now
  violated    the goal is false now; evidence says what the measurement saw
  suppressed  the goal is not being judged because a stated fact excuses it for now
  unknown     the question could not be answered; this is neither satisfied nor violated

The boundary is deliberate: this module never diagnoses and never repairs. It does not invent a
lifecycle, a taxonomy or a "needs a person" category - a session is the only actor that repairs a
violated goal, and `bin/unstick.py` is the only thing that launches one.

Episode files (`$STATE/goals/<name>.json`) hold only the facts needed to decide retry: when the
violation began, how many repair attempts have been made, and when the next one may run. The history
(`<name>.history.jsonl`, plus `checks.jsonl` for whole-set checks) is append-only and is what
`certify` reads in place of the retired certify-clean-day counter.

Usage:
    goals.py check [--goal NAME] [--json] [--repo DIR] [--state DIR]
    goals.py stalled [--json]
    goals.py reopen --goal NAME --because TEXT
    goals.py record-gate --exit {0,1} --tail TEXT
    goals.py certify [--hours 24] [--json]
    goals.py history --goal NAME

Exit status for `check`: 0 every goal satisfied or suppressed, 1 at least one violated, 2 only unknown
findings and no violation.
"""

import argparse
import collections
import datetime
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import time

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_STATE = "/var/lib/fleet-filter"

SATISFIED, VIOLATED, SUPPRESSED, UNKNOWN = "satisfied", "violated", "suppressed", "unknown"
# A repair loop tries three sessions per episode: enough for a diagnosis fix, a follow-up and one
# retry after bad luck; past that the problem is likely the predicate or the environment, not luck.
MAX_ATTEMPTS = 3
BACKOFF_BASE_SECONDS = 1800
# A pull request updated by its own session or by a push is not stalled; one untouched for an hour
# with no verdict on its head is the first sample that can say anything.
PR_FRESH_SECONDS = 3600
# A queued work item handed to the worker with no movement for this long is stalled.
QUEUE_STALE_SECONDS = 6 * 3600
# A parked friction item is a violation once it has sat this long without a budget reset moving it.
FRICTION_PARKED_SECONDS = 24 * 3600
# The friction gate parks a low-evidence report for PARK_DAYS (default 14 days) waiting for a second
# sighting, then expires it; two hourly audit passes of grace before the goal calls it overdue.
FRICTION_AUDIT_GRACE_SECONDS = 2 * 3600
# A goal that stays unknown this long is itself a blind spot worth printing.
BLIND_SECONDS = 2 * 3600
# A suppression is an excuse to defer a verdict, not an erasure of one: past this much continuous
# suppression the episode is judged violated again and the violation clock is kept, so a goal cannot
# sit unjudged behind a held lock for as long as the lock is held.
SUPPRESS_MAX_SECONDS = 6 * 3600
GATE_CACHE_MAX_AGE = 6 * 3600
GATE_TIMEOUT_SECONDS = 2400

Verdict = collections.namedtuple("Verdict", "state evidence")


def _ok(evidence=""):
    """A satisfied verdict carrying the fact that made it true."""
    return Verdict(SATISFIED, evidence)


def _bad(evidence):
    """A violated verdict carrying what was measured."""
    return Verdict(VIOLATED, evidence)


def _suppressed(reason):
    """A verdict that a stated by-design exception excuses this goal for now."""
    return Verdict(SUPPRESSED, reason)


def _unknown(reason):
    """A verdict that the question could not be answered, which is never folded into yes or no."""
    return Verdict(UNKNOWN, reason)


def state_dir(state=None):
    """The state root for this run, read per call so a caller can point one check at a scratch tree."""
    return state or os.environ.get("FLEET_FILTER_STATE") or DEFAULT_STATE


def _iso(epoch):
    """Format an epoch second as a UTC stamp the journal readers already parse."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _parse_iso(text):
    """Epoch seconds for an ISO-8601 UTC stamp written by this loop, or None when unreadable."""
    if not isinstance(text, str) or not text:
        return None
    candidate = text.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"
    try:
        moment = datetime.datetime.fromisoformat(candidate)
    except (ValueError, TypeError):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.timestamp()


def _helper(name):
    """Load one bin helper by path, this file's own directory first so a pinned copy wins.

    The pin directory is what makes tamper detection real: bin/unstick.py copies the predicate closure
    before a repair session starts and re-checks through that copy, so a session that edits the live
    bin/goals.py cannot turn its own attempt into a pass.
    """
    cached = _HELPERS.get(name)
    if cached is not None:
        return cached
    own = os.path.dirname(os.path.abspath(__file__))
    for directory in (own, os.path.join(REPO, "bin")):
        path = os.path.join(directory, name + ".py")
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location("goals_helper_" + name.replace("-", "_"), path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            _HELPERS[name] = module
            return module
    raise ImportError("goals: no helper %s.py next to %s or in %s" % (name, own, REPO))


_HELPERS = {}


def _run(argv, cwd=None, env=None, timeout=120):
    """Run a measurement command and return the CompletedProcess, never raising on non-zero."""
    return subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)


def _bin_path(name, repo):
    """The helper script's path, this file's own directory first so a pinned copy is the one run."""
    own = os.path.dirname(os.path.abspath(__file__))
    for directory in (own, os.path.join(repo, "bin")):
        path = os.path.join(directory, name)
        if os.path.exists(path):
            return path
    return os.path.join(repo, "bin", name)


def _held_leases(state):
    """Map resource name to the holder sentence for every lease that still binds a live holder."""
    leases = _helper("leases")
    held = {}
    directory = leases.leases_dir(state)
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return held
    for name in names:
        if not name.endswith(".json"):
            continue
        resource = name[:-5]
        record, problem = leases.read_lease(resource, state)
        if problem or record is None:
            continue
        alive, reason = leases.lease_state(record)
        if alive:
            held[resource] = reason
    return held


def _budget_status(kind, state, now):
    """(spent, ceiling) for one budget kind today, or (None, None) when the counter is unreadable."""
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    path = os.path.join(state, "budget", "%s-%s.json" % (day, kind))
    try:
        with open(path) as handle:
            record = json.load(handle)
    except FileNotFoundError:
        return 0, None
    except (OSError, ValueError):
        return None, None
    if not isinstance(record, dict) or not isinstance(record.get("spent"), int):
        return None, None
    ceiling = record.get("ceiling") if isinstance(record.get("ceiling"), int) else 12
    return record["spent"], ceiling


def _dispatch_rows(state):
    """The journal's dispatch rows in order; empty when the journal cannot be read."""
    try:
        journal = _helper("journal")
        return journal.rows("dispatch", state=state)
    except Exception:
        return []


def _recent_deferred(state, now, lane="publish-drift", within=1800):
    """True when the lane's most recent outcome is a deferred (75) row younger than `within` seconds."""
    rows = [row for row in _dispatch_rows(state)
            if row.get("lane") == lane and row.get("outcome") not in ("started", None)]
    if not rows:
        return False
    last = rows[-1]
    if last.get("outcome") != "deferred":
        return False
    stamp = _parse_iso(last.get("at"))
    return stamp is not None and 0 <= now - stamp <= within


def check_github_reachable(repo, state, now, held=None):
    """Goal 1: the token mints and one repository GET answers - the loop's senses."""
    ow = _helper("ops-watch")
    try:
        ow.api("")
    except Exception as error:
        return _bad("GitHub is unreachable: %s" % error)
    return _ok("token minted and the repository GET answered")


def check_published_current(repo, state, now, held=None):
    """Goal 2: the public tree matches private HEAD, or a release / live pass / defer explains the gap."""
    ow = _helper("ops-watch")
    try:
        lag = ow.check_public_lag()
    except Exception as error:
        return _unknown("public lag could not be measured: %s" % error)
    if lag is None:
        return _unknown("the published stamp could not be read from public main")
    commits, sha = lag
    if commits == 0:
        return _ok("public tree is at private HEAD (stamp names %s)" % sha[:12])
    held = _held_leases(state) if held is None else held
    for resource in ("checkout", "lane:cve-worker", "lane:unstick"):
        if resource in held:
            return _suppressed("a live pass or session holds %s: %s" % (resource, held[resource]))
    try:
        pulls = ow.api("/pulls?state=open&per_page=50")
    except Exception as error:
        return _unknown("open pull requests could not be read: %s" % error)
    if isinstance(pulls, list):
        releases = [str(p.get("number")) for p in pulls
                    if str((p.get("head") or {}).get("ref") or "").startswith("release/")]
        if releases:
            return _suppressed("open release pull request(s) #%s carry the tree" % ", #".join(releases))
    if _recent_deferred(state, now):
        return _suppressed("publish-drift deferred on exit 75 in the last 30 minutes")
    return _bad("public tree is %d commit(s) behind private HEAD (stamp names %s)" % (commits, sha[:12]))


def check_pr_verdicts(repo, state, now, held=None):
    """Goal 3: every open pull request has a verdict on its current head or a red gate to fix."""
    ow = _helper("ops-watch")
    held = _held_leases(state) if held is None else held
    if "lane:pr-review" in held:
        return _suppressed("pr-review is running: %s" % held["lane:pr-review"])
    try:
        pulls = ow.api("/pulls?state=open&per_page=50")
    except Exception as error:
        return _unknown("open pull requests could not be read: %s" % error)
    if not isinstance(pulls, list):
        return _unknown("the pull request answer was not a list")
    missing, fresh, red = [], [], []
    for pull in pulls:
        number = pull.get("number")
        head = (pull.get("head") or {}).get("sha")
        updated = _parse_iso(pull.get("updated_at") or pull.get("created_at"))
        idle = (now - updated) if updated else 0.0
        try:
            checks = ow.api("/commits/%s/check-runs?per_page=100" % head).get("check_runs", [])
        except Exception as error:
            return _unknown("check runs for #%s could not be read: %s" % (number, error))
        by_name = {c.get("name"): c for c in checks}
        if (by_name.get("gate") or {}).get("conclusion") == "failure":
            red.append("#%s" % number)
            continue
        if "agent-review" in by_name:
            continue
        if idle < PR_FRESH_SECONDS:
            fresh.append("#%s" % number)
        else:
            missing.append("#%s idle %.1fh" % (number, idle / 3600.0))
    if red:
        return _bad("gate is red on %s" % ", ".join(red))
    if missing:
        return _bad("open pull request(s) without a verdict on the current head: %s" % ", ".join(missing))
    if fresh:
        return _suppressed("pull request(s) updated less than an hour ago: %s" % ", ".join(fresh))
    return _ok("%d open pull request(s), all settled" % len(pulls))


def _lifecycle_records(state):
    """Every readable lifecycle record under $STATE/lifecycle, keyed by CVE id."""
    directory = os.path.join(state, "lifecycle")
    records = {}
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return records
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(directory, name)) as handle:
                record = json.load(handle)
        except (OSError, ValueError):
            continue
        if isinstance(record, dict):
            records[record.get("cve") or name[:-5]] = record
    return records


def _last_movement(record, fallback):
    """The newest epoch stamp in a lifecycle record's history, or the fallback mtime."""
    newest = fallback
    for row in (record or {}).get("history") or []:
        stamp = _parse_iso(row.get("at")) if isinstance(row, dict) else None
        if stamp is not None:
            newest = max(newest, stamp)
    return newest


def check_queue_moving(repo, state, now, held=None):
    """Goal 4: queued work moves, and nothing sits parked in blocked/ waiting for nobody."""
    held = _held_leases(state) if held is None else held
    if "lane:cve-worker" in held:
        return _suppressed("cve-worker is running: %s" % held["lane:cve-worker"])
    spent, ceiling = _budget_status("worker", state, now)
    if spent is None:
        return _unknown("the worker budget counter could not be read")
    if ceiling is not None and spent >= ceiling:
        return _suppressed("worker budget is spent today (%d/%d)" % (spent, ceiling))
    queue = os.environ.get("FLEET_FILTER_QUEUE") or os.path.join(state, "workqueue")
    blocked_dir = os.path.join(queue, "blocked")
    try:
        parked_files = sorted(f for f in os.listdir(blocked_dir) if f.endswith(".json"))
    except OSError:
        parked_files = []
    records = _lifecycle_records(state)
    parked_records = sorted(cve for cve, rec in records.items() if rec.get("state") == "parked")
    if parked_files or parked_records:
        names = sorted({f[:-5] for f in parked_files} | set(parked_records))
        return _bad("work is parked and waiting for a session to re-open it: %s" % ", ".join(names))
    try:
        items = sorted(f for f in os.listdir(queue) if f.endswith(".json"))
    except OSError:
        items = []
    stale = []
    for name in items:
        cve = name[:-5]
        try:
            fallback = os.stat(os.path.join(queue, name)).st_mtime
        except OSError:
            continue
        moved = _last_movement(records.get(cve), fallback)
        if now - moved > QUEUE_STALE_SECONDS:
            stale.append("%s idle %.1fh" % (cve, (now - moved) / 3600.0))
    if stale:
        return _bad("queued work has not moved within 6h: %s" % ", ".join(stale))
    if items:
        return _ok("%d queued item(s), none stalled" % len(items))
    return _ok("workqueue is empty")


def _friction_folded(state):
    """The folded friction ledger, or None when it cannot be read (catch SystemExit too)."""
    try:
        module = _helper("friction")
        return module.fold(module.read(os.path.join(state, "friction.jsonl")))
    except (Exception, SystemExit):
        return None


def check_friction_moving(repo, state, now, held=None):
    """Goal 5: every parked friction item is in a shape some deterministic code path will move."""
    held = _held_leases(state) if held is None else held
    if "lane:friction" in held:
        return _suppressed("friction is running: %s" % held["lane:friction"])
    spent, ceiling = _budget_status("friction", state, now)
    if spent is None:
        return _unknown("the friction budget counter could not be read")
    if ceiling is not None and spent >= ceiling:
        return _suppressed("friction budget is spent today (%d/%d)" % (spent, ceiling))
    queue = os.environ.get("FLEET_FILTER_FRICTION_QUEUE") or os.path.join(state, "friction-queue")
    folded = _friction_folded(state)
    if folded is None:
        return _unknown("the friction ledger could not be read")
    try:
        park_days = int(_helper("friction-gate").PARK_DAYS)
    except Exception:
        park_days = 14
    park_seconds = park_days * 86400
    blocked_dir = os.path.join(queue, "blocked")
    try:
        names = sorted(os.listdir(blocked_dir))
    except OSError:
        names = []
    stale, old, overdue, waiting, vanished = [], [], [], [], []
    seen = set()
    for name in names:
        if not name.endswith(".json"):
            continue
        path = os.path.join(blocked_dir, name)
        try:
            with open(path) as handle:
                work = json.load(handle)
        except (OSError, ValueError):
            work = {}
        item_id = work.get("friction_id") if isinstance(work, dict) else None
        record = folded.get(item_id) if item_id is not None else None
        try:
            mtime = os.stat(path).st_mtime
        except OSError:
            continue
        if isinstance(record, dict) and record.get("action") == "done":
            stale.append(name[:-5])
            continue
        if (isinstance(record, dict) and (record.get("decision") or "") == "defer"
                and not record.get("action")):
            seen.add(item_id)
            at = _parse_iso(record.get("decided_at"))
            age = now - (at if at is not None else mtime)
            if age > park_seconds + FRICTION_AUDIT_GRACE_SECONDS:
                overdue.append("%s parked %.1fd past the %dd expiry" % (
                    name[:-5], age / 86400.0, park_days))
            else:
                waiting.append("%s %.1fd/%dd" % (name[:-5], age / 86400.0, park_days))
            continue
        if now - mtime > FRICTION_PARKED_SECONDS:
            old.append("%s parked %.0fh" % (name[:-5], (now - mtime) / 3600.0))
    for item_id, record in folded.items():
        if (isinstance(record, dict) and (record.get("decision") or "") == "defer"
                and not record.get("action") and item_id not in seen):
            vanished.append("friction-%s" % item_id)
    parts = []
    if stale:
        parts.append("closed in the ledger but still parked: " + ", ".join(sorted(stale)))
    if old:
        parts.append("friction item(s) parked longer than a day: " + ", ".join(old))
    if overdue:
        parts.append("low-evidence park(s) past the %dd expiry, audit not disposing: %s"
                     % (park_days, ", ".join(overdue)))
    if vanished:
        parts.append("parked item(s) vanished without a disposition: " + ", ".join(sorted(vanished)))
    if parts:
        return _bad("; ".join(parts))
    return _ok("no friction item stalled; %d low-evidence park(s) awaiting a second sighting under "
               "the %dd policy%s" % (len(waiting), park_days,
                                     (": " + ", ".join(waiting)) if waiting else ""))

def _tracked_dirty(repo):
    """How many tracked files carry uncommitted edits, or None when git cannot answer.

    The runtime-installed verdict needs the tree's own state, not the installer's exit code alone:
    `install-runtime.sh --check` compares installed files to the committed tree (FF-02/A2), so what
    a dirty working tree leaves behind is pending work the next commit will carry, not a stale
    installation to violate.
    """
    try:
        status = _git(repo, "status", "--porcelain", "--untracked-files=no")
    except Exception:
        return None
    if status.returncode != 0:
        return None
    return len([line for line in status.stdout.splitlines() if line.strip()])


def check_runtime_installed(repo, state, now, held=None):
    """Goal 6: installed scripts match the repo, managed timers are active and no unit is failed."""
    held = _held_leases(state) if held is None else held
    script = _bin_path("install-runtime.sh", repo)
    if not os.path.exists(script):
        return _unknown("no install-runtime.sh at %s" % script)
    try:
        done = _run(["bash", script, "--check"], cwd=repo, timeout=120)
    except Exception as error:
        return _unknown("install-runtime --check could not run: %s" % error)
    if done.returncode != 0:
        tail = (done.stdout + done.stderr).strip().splitlines()
        detail = tail[-1] if tail else "exit %d" % done.returncode
        # The dispatcher installs at lane end under the committing pass's lease (friction-241), and an
        # unstick session repairs the same scripts under its lane and checkout leases: a --check run
        # during that window measures the edit in flight, not a stale installation. Failed units and
        # inactive timers below still violate regardless.
        for resource in ("checkout", "lane:unstick"):
            if resource in held:
                return _suppressed("a pass is installing at lane end (%s): %s"
                                   % (resource, detail))
        return _bad("installed runtime differs: %s" % detail)
    lu = _helper("loop-units")
    reg = _helper("lane-registry")
    ow = _helper("ops-watch")
    dispatch_driven = set(reg.dispatch_driven())
    dispatch_state = ow.unit_state("fleet-filter-dispatch.timer")
    inactive = []
    for unit in lu.units():
        current = ow.unit_state(unit)
        if current == "active":
            continue
        if unit in dispatch_driven and dispatch_state == "active":
            continue
        inactive.append("%s is %s" % (unit, current))
    failed = []
    for _timer, service in lu.TIMERS:
        if service and ow.systemctl("is-failed", service) == "failed":
            failed.append(service)
    if inactive or failed:
        parts = []
        if inactive:
            parts.append("inactive timers: %s" % ", ".join(inactive))
        if failed:
            parts.append("failed units: %s" % ", ".join(failed))
        return _bad("; ".join(parts))
    # FF-02/A2: the comparison above was against the committed tree, so uncommitted edits are pending
    # work, not a violation. The goal reports them as such - a stated wait for the next commit -
    # instead of the false violation a working-tree comparison used to produce.
    dirty = _tracked_dirty(repo)
    if dirty:
        return _suppressed("%d tracked file(s) pending commit; installed runtime matches the "
                           "committed tree" % dirty)
    return _ok("installed scripts match the repository and every managed timer is active")


def check_gateway_current(repo, state, now, held=None):
    """Goal 7: the installed gateway binary is the recorded build of the current gateway source."""
    ow = _helper("ops-watch")
    binary = os.environ.get("FLEET_FILTER_GATEWAY_BINARY") or ow.GATEWAY_BINARY
    if not os.path.exists(binary):
        return _suppressed("no gateway binary installed at %s" % binary)
    try:
        findings = ow.check_gateway_binary(artifacts_dir=os.path.join(repo, "data", "artifacts"),
                                           binary_path=binary)
    except Exception as error:
        return _unknown("the gateway binary could not be checked: %s" % error)
    real = [f for f in findings if f != ow.GATEWAY_UNVERIFIED]
    if real:
        return _bad("; ".join(real))
    if ow.GATEWAY_UNVERIFIED in findings:
        return _unknown(ow.GATEWAY_UNVERIFIED)
    return _ok("installed gateway matches the current source and its artifact record")


def _git(repo, *args, timeout=60):
    """Run one git command in the repository for a measurement, returning CompletedProcess."""
    return _run(["git", "-C", repo] + list(args), timeout=timeout)


def _worktree_key(repo):
    """(HEAD sha, hash of the working tree's status) identifying one tree for the gate cache."""
    head = _git(repo, "rev-parse", "HEAD")
    if head.returncode != 0:
        return None, None
    # Untracked files cannot make a broken HEAD green (publish-if-drift documents the same rule), and
    # tmp/ scratch churn must not invalidate an answer about the tracked tree.
    status = _git(repo, "status", "--porcelain", "--untracked-files=no")
    dirty = status.stdout if status.returncode == 0 else "?"
    return head.stdout.strip(), hashlib.sha256(dirty.encode()).hexdigest()[:16]


def run_gate(repo):
    """Run the full gate on the tree and return (exit code, last output line); tests replace this."""
    env = dict(os.environ)
    env["PATH"] = "%s/.cargo/bin:%s" % (os.path.expanduser("~"), env.get("PATH", ""))
    env["VENV"] = os.path.join(repo, ".venv")
    env.setdefault("TIMEOUT", "900")
    env.setdefault("LOCK_WAIT", "60")
    script = _bin_path("check.sh", repo)
    try:
        done = _run(["bash", script, "--all"], cwd=repo, env=env, timeout=GATE_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return 124, "check.sh --all timed out after %ds" % GATE_TIMEOUT_SECONDS
    except OSError as error:
        return 2, "check.sh --all could not run: %s" % error
    lines = (done.stdout + done.stderr).strip().splitlines()
    return done.returncode, (lines[-1] if lines else "")


def _write_gate_cache(state, head, dirty, code, tail, now):
    """Atomically record a measured gate answer for one (HEAD, dirty) tree, for the next check.

    Only exit 0 or 1 may be written: 75 (a busy lock) or a timeout says nothing about the tree, and
    caching that for six hours froze the goal at unknown while the lock was long gone. The write is
    to a temporary file that is renamed over the cache, so a reader never sees a half file.
    """
    if code not in (0, 1):
        return
    cache_path = os.path.join(state, "goals", "gate.cache.json")
    try:
        os.makedirs(os.path.dirname(cache_path), exist_ok=True)
        tmp = cache_path + ".tmp.%d" % os.getpid()
        with open(tmp, "w") as handle:
            json.dump({"head": head, "dirty": dirty, "at": now, "exit": code, "tail": tail}, handle)
        os.replace(tmp, cache_path)
    except OSError:
        pass


def check_gate_green(repo, state, now, held=None, allow_live_gate=True):
    """Goal 8: check.sh --all passes on the current tree, cached by (HEAD, dirty) so it runs once."""
    head, dirty = _worktree_key(repo)
    if head is None:
        return _unknown("the checkout's HEAD could not be read")
    cache_path = os.path.join(state, "goals", "gate.cache.json")
    try:
        with open(cache_path) as handle:
            cache = json.load(handle)
    except (OSError, ValueError):
        cache = {}
    if (isinstance(cache, dict) and cache.get("head") == head and cache.get("dirty") == dirty
            and cache.get("exit") in (0, 1)
            and 0 <= now - (cache.get("at") or 0) <= GATE_CACHE_MAX_AGE):
        code = cache["exit"]
        tail = cache.get("tail", "")
        if code == 0:
            return _ok("check.sh --all passed on %s" % head[:8])
        return _bad("check.sh --all failed on %s: %s" % (head[:8], tail))
    held = _held_leases(state) if held is None else held
    if "checkout" in held:
        return _suppressed("another pass holds the checkout: %s" % held["checkout"])
    if "lane:unstick" in held:
        return _suppressed("an unstick session is running: %s" % held["lane:unstick"])
    if not allow_live_gate:
        # The unstick tick reads the recorded answer; it must not launch a 17-minute gate inside a
        # 15-minute schedule (or inside the 300s post-session predicate). The next pass records it.
        return _unknown("no recorded gate answer for %s (%s); waiting for a pass to measure"
                        % (head[:8], dirty))
    code, tail = run_gate(repo)
    # The gate takes minutes: a writer that committed while it ran moved the tree it judged, so the
    # answer is about a tree that no longer exists. Re-ask the tree before believing the run, and do
    # not cache an answer that belongs to neither the tree checked nor the one judged.
    moved_head, moved_dirty = _worktree_key(repo)
    if (moved_head, moved_dirty) != (head, dirty):
        return _unknown("the tree moved during the gate; not measured")
    _write_gate_cache(state, head, dirty, code, tail, now)
    if code == 0:
        return _ok("check.sh --all passed on %s" % head[:8])
    if code == 1:
        return _bad("check.sh --all failed on %s: %s" % (head[:8], tail))
    return _unknown("check.sh --all did not measure (exit %d): %s" % (code, tail))


# The leases that can explain this goal's state, named the way the sibling goals name theirs
# (friction-250). `checkout` is the shared checkout every checkout-taking lane, the unstick pass and
# dispatch's own `push_private` work in; `lane:cve-worker` is the lane dispatch runs without a
# checkout lease (dispatch.CHECKOUT_FREE_LANES) and that still commits here; `lane:unstick` remains
# named for a direct repair session that held the lane lease before it took the checkout lease. A
# lease on anything else cannot move this checkout's HEAD, so it cannot excuse a gap in it.
PRIVATE_PUSH_RESOURCES = ("checkout", "lane:cve-worker", "lane:unstick")


def check_private_pushed(repo, state, now, held=None):
    """Goal 9: origin/main carries this checkout's commits, measured after a real fetch.

    The measurement is read-only - a fetch and a rev-list count - so a lease elsewhere is no reason
    to skip it. The old form answered suppressed for *every* held lease, which on a busy host meant
    the goal was never judged: the six-hour suppression ceiling (`SUPPRESS_MAX_SECONDS`) then
    converted a fully pushed, healthy checkout into a violation no unstick session could clear
    (friction-250). So the measurement runs first and the leases only explain a gap, exactly as
    `check_published_current` does: level HEAD is satisfied whoever holds what, a HEAD that is ahead
    is excused only by a lease listed in `PRIVATE_PUSH_RESOURCES` - named in the reason - and is a
    violation when nothing that could hold a commit here is live. A fetch that cannot run stays
    unknown rather than becoming an excuse for it.
    """
    held = _held_leases(state) if held is None else held
    try:
        fetch = _git(repo, "fetch", "--quiet", "origin", timeout=60)
    except Exception as error:
        return _unknown("git fetch could not run: %s" % error)
    if fetch.returncode != 0:
        return _unknown("cannot fetch origin: %s" % (fetch.stderr.strip() or "exit %d" % fetch.returncode))
    counted = _git(repo, "rev-list", "--count", "origin/main..HEAD")
    if counted.returncode != 0 or not counted.stdout.strip().isdigit():
        return _unknown("origin/main could not be compared with HEAD")
    ahead = int(counted.stdout.strip())
    if ahead == 0:
        return _ok("origin/main is at HEAD")
    for resource in PRIVATE_PUSH_RESOURCES:
        if resource in held:
            return _suppressed("a live pass or session holds %s: %s" % (resource, held[resource]))
    return _bad("%d commit(s) are ahead of origin/main" % ahead)


GOALS = (
    {"name": "github-reachable", "title": "GitHub is reachable with a minted token",
     "grace": 3600, "check": check_github_reachable},
    {"name": "published-current", "title": "the public tree matches private HEAD",
     "grace": 7200, "check": check_published_current},
    {"name": "pr-verdicts", "title": "every open pull request has a verdict on its current head",
     "grace": 5 * 3600, "check": check_pr_verdicts},
    {"name": "queue-moving", "title": "queued work is moving and nothing is parked",
     "grace": 6 * 3600, "check": check_queue_moving},
    {"name": "friction-moving", "title": "friction items are moving",
     "grace": 24 * 3600, "check": check_friction_moving},
    {"name": "runtime-installed", "title": "installed runtime matches the repo and timers are active",
     "grace": 1800, "check": check_runtime_installed},
    {"name": "gateway-current", "title": "the installed gateway matches the current source",
     "grace": 3600, "check": check_gateway_current},
    {"name": "gate-green", "title": "check.sh --all is green on the current tree",
     "grace": 3600, "check": check_gate_green},
    {"name": "private-pushed", "title": "origin/main has every private commit",
     "grace": 3600, "check": check_private_pushed},
)
GOAL_NAMES = tuple(spec["name"] for spec in GOALS)


def goal_spec(name):
    """The registry entry for one goal name, or None."""
    for spec in GOALS:
        if spec["name"] == name:
            return spec
    return None


def check_all(repo=None, state=None, now=None, only=None, ignore_resources=(),
              allow_live_gate=True):
    """Return {goal name: Verdict}; one goal's exception becomes unknown and never blinds the rest.

    ignore_resources drops the named leases from the held-lease map for this pass only: the unstick
    driver ignores lane:unstick so its own tick measures the goals it is checking instead of
    suppressing them, while a heartbeat session keeps the full map. allow_live_gate=False lets the
    unstick tick read the recorded gate answer without launching a gate inside its schedule.
    """
    repo = repo or REPO
    state = state_dir(state)
    now = time.time() if now is None else now
    held = _held_leases(state)
    if ignore_resources:
        ignored = set(ignore_resources)
        held = {resource: reason for resource, reason in held.items() if resource not in ignored}
    results = collections.OrderedDict()
    for spec in GOALS:
        if only and spec["name"] != only:
            continue
        try:
            if spec["name"] == "gate-green":
                results[spec["name"]] = spec["check"](repo, state, now, held=held,
                                                       allow_live_gate=allow_live_gate)
            else:
                results[spec["name"]] = spec["check"](repo, state, now, held=held)
        except Exception as error:
            results[spec["name"]] = _unknown("check raised: %s" % error)
    return results


def _goals_dir(state):
    """The directory holding episode and history files."""
    return os.path.join(state, "goals")


def _episode_path(state, name):
    """Path of one goal's episode file."""
    return os.path.join(_goals_dir(state), name + ".json")


def load_episode(state, name):
    """One goal's episode dict, or {} when it has none or it could not be read."""
    try:
        with open(_episode_path(state, name)) as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        return {}
    return record if isinstance(record, dict) else {}


def save_episode(state, name, episode):
    """Write one goal's episode atomically, so a reader never sees a half file."""
    path = _episode_path(state, name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "w") as handle:
        json.dump(episode, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(tmp, path)


def _append_line(path, record):
    """Append one JSON line to a history file and fsync it."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def _suppression_verdict(episode, verdict, now):
    """A SUPPRESSED verdict with an old violation clock is re-judged instead of excused.

    Suppression keeps the violation clock, the attempts and the stuck record, but it must not last
    for ever: when one suppression has been in place longer than SUPPRESS_MAX_SECONDS against an
    active violation, the goal has been unjudged for six hours with a known failure on the table, and
    the episode records a VIOLATED verdict that names the suppression and the kept clock. The
    returned verdict is the one the episode, the history line and the aggregate sample record.
    """
    if verdict.state != SUPPRESSED:
        return verdict
    since = episode.get("suppressed_since")
    if not since or episode.get("last_verdict") != SUPPRESSED:
        since = _iso(now)
        episode["suppressed_since"] = since
    started = _parse_iso(episode.get("first_violated_at"))
    since_epoch = _parse_iso(since)
    if started is None or since_epoch is None or now - since_epoch <= SUPPRESS_MAX_SECONDS:
        return verdict
    hours = (now - since_epoch) / 3600.0
    return _bad("unjudged for %.1fh while suppressed (%s); violation clock kept"
                % (hours, verdict.evidence))


def update_episodes(results, state=None, now=None):
    """Persist the episodes and history for one check pass and return {name: episode}."""
    state = state_dir(state)
    now = time.time() if now is None else now
    stamps = {}
    episodes = {}
    for name, verdict in results.items():
        episode = load_episode(state, name)
        episode["goal"] = name
        episode["last_checked_at"] = _iso(now)
        verdict = _suppression_verdict(episode, verdict, now)
        episode["last_verdict"] = verdict.state
        episode["evidence"] = verdict.evidence
        if verdict.state == SATISFIED:
            episode["first_violated_at"] = None
            episode["attempts"] = 0
            episode["last_attempt_at"] = None
            episode["next_attempt_at"] = None
            episode["stuck_at"] = None
            episode["suppressed_since"] = None
        elif verdict.state == SUPPRESSED:
            # Same as unknown for the episode: the violation clock, attempts, next retry and the
            # stuck record survive the excuse; only the suppression's own start is recorded.
            episode.setdefault("first_violated_at", None)
            episode["attempts"] = int(episode.get("attempts") or 0)
        elif verdict.state == VIOLATED:
            if not episode.get("first_violated_at"):
                episode["first_violated_at"] = _iso(now)
            episode["attempts"] = int(episode.get("attempts") or 0)
            episode["suppressed_since"] = None
        else:
            episode.setdefault("first_violated_at", None)
            episode["attempts"] = int(episode.get("attempts") or 0)
            episode["suppressed_since"] = None
        save_episode(state, name, episode)
        _append_line(os.path.join(_goals_dir(state), name + ".history.jsonl"),
                     {"at": _iso(now), "verdict": verdict.state, "evidence": verdict.evidence})
        stamps[name] = verdict.state
        episodes[name] = episode
    if set(results) == set(GOAL_NAMES):
        _append_line(os.path.join(_goals_dir(state), "checks.jsonl"),
                     {"at": _iso(now), "verdicts": stamps})
    return episodes


def stalled(state=None, now=None, goal=None):
    """Goals currently eligible for a repair attempt, oldest violation first."""
    state = state_dir(state)
    now = time.time() if now is None else now
    eligible = []
    for index, spec in enumerate(GOALS):
        if goal and spec["name"] != goal:
            continue
        episode = load_episode(state, spec["name"])
        if episode.get("last_verdict") != VIOLATED:
            continue
        started = _parse_iso(episode.get("first_violated_at"))
        if started is None:
            continue
        if now - started < spec["grace"]:
            continue
        if episode.get("stuck_at"):
            continue
        if int(episode.get("attempts") or 0) >= MAX_ATTEMPTS:
            continue
        next_at = _parse_iso(episode.get("next_attempt_at"))
        if next_at is not None and now < next_at:
            continue
        eligible.append((started, index, {
            "goal": spec["name"],
            "title": spec["title"],
            "first_violated_at": episode.get("first_violated_at"),
            "age_seconds": int(now - started),
            "attempts": int(episode.get("attempts") or 0),
            "evidence": episode.get("evidence", ""),
        }))
    eligible.sort(key=lambda row: (row[0], row[1]))
    return [row[2] for row in eligible]


def reopen(state, goal, because, now=None):
    """Allow retries for a stuck goal again, keeping its violation clock and history."""
    if goal_spec(goal) is None:
        raise SystemExit("goals: unknown goal %r; one of %s" % (goal, ", ".join(GOAL_NAMES)))
    state = state_dir(state)
    now = time.time() if now is None else now
    episode = load_episode(state, goal)
    episode["goal"] = goal
    episode["attempts"] = 0
    episode["next_attempt_at"] = None
    episode["stuck_at"] = None
    episode["reopened"] = {"at": _iso(now), "because": because}
    save_episode(state, goal, episode)
    return episode


def _read_checks(state):
    """Every aggregate check sample, oldest first; unreadable lines are skipped."""
    path = os.path.join(_goals_dir(state), "checks.jsonl")
    samples = []
    try:
        with open(path) as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                stamp = _parse_iso(row.get("at")) if isinstance(row, dict) else None
                if stamp is not None and isinstance(row.get("verdicts"), dict):
                    samples.append((stamp, row["verdicts"]))
    except OSError:
        return []
    samples.sort(key=lambda pair: pair[0])
    return samples


def certify(state=None, hours=24.0, now=None):
    """Whether all goals stayed satisfied/suppressed for a continuous stretch: (bool, sentence)."""
    state = state_dir(state)
    now = time.time() if now is None else now
    stuck = [spec["name"] for spec in GOALS if load_episode(state, spec["name"]).get("stuck_at")]
    if stuck:
        return False, "open stuck episode(s): %s" % ", ".join(stuck)
    samples = _read_checks(state)
    if not samples:
        return False, "no goal check samples yet"
    end_stamp, end_verdicts = samples[-1]
    if now - end_stamp > 1200:
        return False, "last check is %.0f minutes old" % ((now - end_stamp) / 60.0)
    good_states = (SATISFIED, SUPPRESSED)
    start_stamp = end_stamp
    for index in range(len(samples) - 1, -1, -1):
        stamp, verdicts = samples[index]
        states = set(verdicts.values())
        if states - set(good_states):
            break
        if index < len(samples) - 1:
            newer = samples[index + 1][0]
            if newer - stamp > 1200:
                break
        start_stamp = stamp
        if end_stamp - start_stamp >= hours * 3600:
            break
    stretch = end_stamp - start_stamp
    if stretch < hours * 3600:
        return False, "longest clean stretch is %.1fh, need %.1fh (samples %d)" % (
            stretch / 3600.0, hours, len(samples))
    worker_ran = any(row.get("lane") == "cve-worker" and row.get("outcome") == "ran"
                     and (_parse_iso(row.get("at")) or 0) >= start_stamp
                     for row in _dispatch_rows(state))
    if not worker_ran:
        queue = os.environ.get("FLEET_FILTER_QUEUE") or os.path.join(state, "workqueue")
        try:
            queued = [f for f in os.listdir(queue) if f.endswith(".json")]
        except OSError:
            queued = []
        if queued:
            return False, "no cve-worker run inside the stretch and %d item(s) are queued" % len(queued)
    return True, "certified: %.1fh continuous stretch, every goal satisfied or suppressed" % (
        stretch / 3600.0)


def _print_verdicts(results):
    """Print one line per goal in human-readable form."""
    for name, verdict in results.items():
        print("%s: %s%s" % (name, verdict.state, (" - " + verdict.evidence) if verdict.evidence else ""))


def main(argv=None):
    """CLI entry point for check, stalled, reopen, certify and history."""
    parser = argparse.ArgumentParser(description="Ask whether the loop's goals are true")
    parser.add_argument("--repo", default=None)
    parser.add_argument("--state", default=None)
    sub = parser.add_subparsers(dest="command")
    check = sub.add_parser("check", help="evaluate every goal and record episodes")
    check.add_argument("--goal", default=None)
    check.add_argument("--json", action="store_true")
    check.add_argument("--ignore-own-lease", action="store_true",
                       help="ignore lane:unstick and checkout and read the recorded gate answer only")
    sub.add_parser("stalled", help="list goals eligible for a repair attempt").add_argument(
        "--json", action="store_true")
    reopen_parser = sub.add_parser("reopen", help="reset a stuck goal's retry budget")
    reopen_parser.add_argument("--goal", required=True)
    reopen_parser.add_argument("--because", required=True)
    record_parser = sub.add_parser(
        "record-gate", help="record a measured gate answer from a run made outside this check")
    record_parser.add_argument("--exit", dest="exit_code", type=int, required=True)
    record_parser.add_argument("--tail", required=True)
    certify_parser = sub.add_parser("certify", help="check for a clean stretch of goal samples")
    certify_parser.add_argument("--hours", type=float, default=24.0)
    certify_parser.add_argument("--json", action="store_true")
    history_parser = sub.add_parser("history", help="print one goal's history")
    history_parser.add_argument("--goal", required=True)
    args = parser.parse_args(argv)
    repo = args.repo or REPO
    state = state_dir(args.state)
    if args.command == "check":
        if args.goal and goal_spec(args.goal) is None:
            print("goals: unknown goal %r" % args.goal, file=sys.stderr)
            return 2
        ignore = ("lane:unstick", "checkout") if args.ignore_own_lease else ()
        results = check_all(repo=repo, state=state, only=args.goal,
                            ignore_resources=ignore, allow_live_gate=not args.ignore_own_lease)
        update_episodes(results, state=state)
        if args.json:
            print(json.dumps({name: {"state": v.state, "evidence": v.evidence}
                              for name, v in results.items()}, indent=2, sort_keys=True))
        else:
            _print_verdicts(results)
        states = [v.state for v in results.values()]
        if VIOLATED in states:
            return 1
        if UNKNOWN in states:
            return 2
        return 0
    if args.command == "stalled":
        rows = stalled(state)
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            for row in rows:
                print("%s: violated for %ds, %d attempt(s): %s" % (
                    row["goal"], row["age_seconds"], row["attempts"], row["evidence"]))
        return 0
    if args.command == "reopen":
        reopen(state, args.goal, args.because)
        print("goals: reopened %s" % args.goal)
        return 0
    if args.command == "record-gate":
        # The drift lane runs the gate itself while holding the worktree lock; this records its
        # measured answer so the next gate-green check reuses it instead of re-running the gate on
        # the same tree. Only a measured exit is accepted, and the tree the answer belongs to is the
        # one the cache key names - a tree whose HEAD cannot be read has no answer to record.
        head, dirty = _worktree_key(repo)
        if head is None:
            print("goals: cannot read the checkout's HEAD; the gate answer has no tree to name",
                  file=sys.stderr)
            return 2
        if args.exit_code not in (0, 1):
            print("goals: record-gate takes a measured gate exit (0 or 1), not %d" % args.exit_code,
                  file=sys.stderr)
            return 75
        _write_gate_cache(state, head, dirty, args.exit_code, args.tail, time.time())
        print("goals: gate answer recorded for %s" % head[:8])
        return 0
    if args.command == "certify":
        ok, sentence = certify(state=state, hours=args.hours)
        if args.json:
            print(json.dumps({"certified": ok, "message": sentence}))
        else:
            print("certify: %s - %s" % ("CERTIFIED" if ok else "NOT CERTIFIED", sentence))
        return 0 if ok else 1
    if args.command == "history":
        path = os.path.join(_goals_dir(state), args.goal + ".history.jsonl")
        try:
            with open(path) as handle:
                sys.stdout.write(handle.read())
        except OSError as error:
            print("goals: cannot read %s: %s" % (path, error), file=sys.stderr)
            return 2
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
