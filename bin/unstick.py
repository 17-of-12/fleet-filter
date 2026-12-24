#!/usr/bin/env python3
"""Work one stalled goal of the release loop with a bounded, general-purpose session.

The loop's senses and verdicts are deterministic (bin/goals.py): they measure whether each goal is
true and for how long it has not been. This file is the repair half. When a goal has been violated
for its grace period, this driver pins a copy of the predicate, launches ONE bounded `pi -p` session
with the symptom, the evidence and the exact success condition, then re-runs the PINNED predicate.
The session's report is never read as proof: the pinned check decides, and a session that edits the
live predicate cannot turn its own attempt into a pass (`predicate-changed`).

It is a lane (config/lanes.json "unstick"), so it inherits the dispatcher's lease, process-group
kill, snapshot and journal-before-release properties. Bounds: one session per pass (the lane lease),
a daily budget (kind "unstick"), at most MAX_ATTEMPTS tries per episode at 30/60/120-minute backoff,
then a visible STUCK record and no further launches for that goal until `goals.py reopen`.

Usage:
    unstick.py [--dry-run] [--goal NAME] [--repo DIR] [--state DIR] [--timeout SECONDS]

Exit status: 0 nothing stalled or goal recovered; 1 session ran and the goal is still violated;
2 cannot look; 3 budget or lock blocked; 75 the shared-session lock is held by another session.
"""

import argparse
import fcntl
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import time

REPO = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_STATE = "/var/lib/fleet-filter"

# The predicate closure copied before a session starts. These are the files whose bytes decide
# whether the goal is satisfied; the pinned copy is what the driver re-runs afterwards. check.sh is
# not here because its repository root is derived from its own path, so a copy outside the checkout
# cannot run; a session that edits check.sh to pass a gate is caught by the commit-surface audit and
# the full gate, not by the pin.
PIN_FILES = ("goals.py", "ops-watch.py", "leases.py", "journal.py", "loop-units.py",
             "lane-registry.py", "loop-state.py", "queue-item.py", "budget.py")
# A repair session gets the same two-hour ceiling the friction worker gets; a stalled-pipeline fix is
# a diagnostic task, not a CVE worktree build.
SESSION_TIMEOUT = int(os.environ.get("FLEET_FILTER_UNSTICK_TIMEOUT", "7200"))
STALL_MINUTES = int(os.environ.get("FLEET_FILTER_UNSTICK_STALL_MINUTES", "30"))
BUDGET_KIND = "unstick"
BUDGET_CEILING = int(os.environ.get("FLEET_FILTER_UNSTICK_BUDGET", "6"))
SHARED_LOCK = "shared-session.lock"

# The paragraph every unattended lane prompt carries (owner directive 2026-12-23). A repair session
# is the operator for this goal; there is no human behind it to consult or to bail it out.
NO_HUMAN_PARAGRAPH = (
    "You are running unattended, as part of an automated release loop. There is no human in this "
    "conversation and nobody is waiting to be consulted: you are the operator for this task. Decide, "
    "act, and record what you decided. A question left in a report is the same as no decision - the "
    "next tick starts another session on the same item and the loop learns nothing. This project is a "
    "machine defending against AI attackers at machine speed; a human cannot react at that speed and "
    "no human is coming to bail you out. There is no such thing as a pre-existing issue: what you see "
    "is yours to fix, and finishing the task keeps the defence running."
)

_GOALS = {}


def state_dir(state=None):
    """The state root for this run, read per call so a test can point a driver at a scratch tree."""
    return state or os.environ.get("FLEET_FILTER_STATE") or DEFAULT_STATE


def _iso(epoch):
    """Format an epoch second as the UTC stamp the loop's readers parse."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def _sha256(path):
    """The sha256 hex of one file, or None when it cannot be read."""
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 16), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def goals_module(repo):
    """Load bin/goals.py from the checkout being worked, falling back to this file's directory."""
    repo = os.path.abspath(repo)
    cached = _GOALS.get(repo)
    if cached is not None:
        return cached
    candidates = [os.path.join(repo, "bin", "goals.py"),
                  os.path.join(os.path.dirname(os.path.abspath(__file__)), "goals.py")]
    for path in candidates:
        if os.path.exists(path):
            spec = importlib.util.spec_from_file_location("unstick_goals", path)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            _GOALS[repo] = module
            return module
    raise SystemExit("unstick: no goals.py in %s or beside %s" % (repo, __file__))


def pin_predicate(repo, state, goal, attempt):
    """Copy the predicate closure before a session starts and return the pin directory.

    The pinned goals.py resolves its helper modules from its own directory first (bin/goals.py
    `_helper`), so the post-session check runs the pre-session bytes against the live world.
    """
    pin_dir = os.path.join(state, "unstick", "%s-%d" % (goal, attempt), "pin", "bin")
    if os.path.isdir(pin_dir):
        shutil.rmtree(pin_dir)
    os.makedirs(pin_dir)
    for name in PIN_FILES:
        source = os.path.join(repo, "bin", name)
        if os.path.exists(source):
            shutil.copy2(source, os.path.join(pin_dir, name))
    return pin_dir


def pre_repair(goal, repo, state):
    """The one deterministic repair this driver may make itself: start inactive managed units."""
    if goal != "runtime-installed":
        return []
    goals = goals_module(repo)
    ow = goals._helper("ops-watch")
    try:
        _findings, repaired = ow.check_timers()
    except Exception as error:
        return ["could not run the deterministic unit start: %s" % error]
    return ["started unit %s" % unit for unit in repaired]


def _prior_attempts(goals, state, goal):
    """Journal detail strings for this goal's earlier unstick attempts, oldest first."""
    rows = goals._dispatch_rows(state)
    out = []
    for row in rows:
        if row.get("lane") == "unstick" and row.get("goal") == goal and row.get("outcome") != "started":
            out.append("%s #%s %s: %s" % (row.get("at"), row.get("attempt"), row.get("outcome"),
                                          (row.get("detail") or "")[:200]))
    return out


def build_prompt(goal, episode, attempt, pin_dir, repo, state, evidence_paths, prior):
    """The prompt one repair session reads: symptom, evidence, exact success condition and rules."""
    goals = goals_module(repo)
    spec = goals.goal_spec(goal)
    title = spec["title"] if spec else goal
    paths = "\n".join("  " + path for path in evidence_paths)
    prior_text = "\n".join("  " + line for line in prior[-5:]) or "  (none)"
    return (
        "Fix one stalled goal of this project's release loop. A deterministic check measured the goal\n"
        "below as violated for at least its grace period and no automated lane has resolved it.\n\n"
        + NO_HUMAN_PARAGRAPH + "\n\n"
        "  goal:            %s\n"
        "  title:           %s\n"
        "  first violated:  %s\n"
        "  attempt:         %d of %d\n"
        "  evidence:        %s\n\n"
        "Previous attempts on this goal:\n%s\n\n"
        "Evidence to read first (paths, not prose):\n%s\n\n"
        "Done means: `python3 %s/bin/goals.py check --goal %s` prints satisfied. The driver re-runs\n"
        "the pinned copy of the predicate at %s/goals.py after you exit; your report is not proof.\n\n"
        "Work in %s.\n\n"
        "Rules:\n"
        "- Do not weaken a gate, a test or a predicate to make the check pass. Do not edit bin/goals.py\n"
        "  or the measurement helpers it loads to make this goal pass: the driver re-runs the pinned\n"
        "  pre-session copy, so such an edit counts as a failed attempt and is recorded as\n"
        "  predicate-changed. If the predicate itself is wrong, file it with\n"
        "  `bin/friction.py add --lane worker --kind gate --what '...' --where 'path:line' --repro '<cmd>'`\n"
        "  and say so in your report.\n"
        "- Commit under the worktree lock: `bin/worktree-lock.sh \"unstick:%s: commit\" -- bash -c\n"
        "  'cd %s && git add <files> && git commit -F <message file>'`. Exit 75 means wait 60 seconds\n"
        "  and retry once. Commit messages must pass bin/commit-lint.py.\n"
        "- Run the targeted tests for what you changed (grep -rl --include='test_*.py' -- \"<changed\n"
        "  file name>\" %s/tests) and bin/check.sh --all if the gate itself changed. Do not weaken a\n"
        "  test to make it pass.\n"
        "- The working tree may be dirty from an earlier attempt: inspect it and commit or revert it\n"
        "  with reasons.\n"
        "- Report at the end: what you changed, the commands you ran and their output, what you did\n"
        "  not do and why, and anything the environment did that surprised you.\n"
    ) % (goal, title, episode.get("first_violated_at", "?"), attempt, goals.MAX_ATTEMPTS,
         episode.get("evidence", ""), prior_text, paths, repo, goal, pin_dir, repo, goal, repo, repo)


def evidence_paths(goal, repo, state):
    """The concrete files and commands a repair session should open first."""
    paths = [
        os.path.join(state, "goals", goal + ".json"),
        os.path.join(state, "goals", goal + ".history.jsonl"),
        os.path.join(state, "goals", "checks.jsonl"),
        os.path.join(state, "journal.jsonl"),
        os.path.join(state, "digest"),
        os.path.join(state, "worktree.lock.holder"),
    ]
    for extra in ("publish-if-drift-gate.log", "publish-if-drift-gate.failed.log",
                  "publish-if-drift.log", "ops-watch.log", "stuck-watch.log"):
        candidate = os.path.join(state, extra)
        if os.path.exists(candidate):
            paths.append(candidate)
    return paths


def acquire_shared_lock(state):
    """Take the shared-session flock non-blocking; return the open fd, or None when another holds it."""
    os.makedirs(state, exist_ok=True)
    path = os.path.join(state, SHARED_LOCK)
    handle = open(path, "a+")
    try:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        return None
    return handle


def budget_status(state, now):
    """(spent, ceiling) for today's unstick budget, or (None, ceiling) when the counter is unreadable."""
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    path = os.path.join(state, "budget", "%s-%s.json" % (day, BUDGET_KIND))
    ceiling = BUDGET_CEILING
    try:
        with open(path) as handle:
            record = json.load(handle)
    except FileNotFoundError:
        return 0, ceiling
    except (OSError, ValueError):
        return None, ceiling
    if not isinstance(record, dict) or not isinstance(record.get("spent"), int):
        return None, ceiling
    recorded_ceiling = record.get("ceiling")
    if isinstance(recorded_ceiling, int):
        ceiling = recorded_ceiling
    return record["spent"], ceiling


def spend_budget(state, ceiling, now):
    """Increment today's unstick counter in the budget.py file shape, returning (spent, ceiling)."""
    spent, _recorded = budget_status(state, now)
    if spent is None:
        raise ValueError("the unstick budget counter is unreadable")
    spent += 1
    day = time.strftime("%Y-%m-%d", time.gmtime(now))
    directory = os.path.join(state, "budget")
    os.makedirs(directory, exist_ok=True)
    target = os.path.join(directory, "%s-%s.json" % (day, BUDGET_KIND))
    tmp = target + ".tmp.%d" % os.getpid()
    with open(tmp, "w") as handle:
        json.dump({"spent": spent, "ceiling": ceiling, "at": _iso(now)}, handle)
    os.replace(tmp, target)
    return spent, ceiling


def resolve_pi_binary():
    """The pi binary: $PI_BIN, then PATH, then $HOME/.local/bin/pi, the same resolution the lanes use."""
    explicit = os.environ.get("PI_BIN")
    if explicit:
        return explicit if os.access(explicit, os.X_OK) else ""
    found = shutil.which("pi")
    if found:
        return found
    fallback = os.path.join(os.environ.get("PI_HOME") or os.path.expanduser("~"), ".local", "bin", "pi")
    return fallback if os.access(fallback, os.X_OK) else ""


def spawn_session(prompt, repo, state, log_path, timeout, pi_bin):
    """Run one bounded pi session with the stall watchdog; return (exit code, stalled flag)."""
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    env = dict(os.environ)
    env["FLEET_FILTER_REPO"] = repo
    env["FLEET_FILTER_STATE"] = state
    argv = ["stdbuf", "-oL", "-eL", "timeout", str(timeout), pi_bin, "-p", prompt]
    watchdog = None
    with open(log_path, "ab") as log:
        proc = subprocess.Popen(argv, cwd=repo, env=env, stdout=log, stderr=log)
        stall = os.path.join(repo, "bin", "stall-watch.sh")
        if os.path.exists(stall):
            watchdog = subprocess.Popen(
                ["bash", stall, "--pid", str(proc.pid), "--log", log_path, "--worktree", repo,
                 "--minutes", str(STALL_MINUTES), "--label", "unstick"],
                cwd=repo, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        code = proc.wait()
        if watchdog is not None:
            watchdog.terminate()
            try:
                watchdog.wait(timeout=10)
            except subprocess.TimeoutExpired:
                watchdog.kill()
    flag = log_path + ".stalled"
    stalled = os.path.exists(flag)
    if stalled:
        os.remove(flag)
    return code, stalled


def run_predicate(module_path, goal, repo, state):
    """Run one goals.py check for a single goal in a subprocess; return (state, evidence)."""
    env = dict(os.environ)
    env["FLEET_FILTER_REPO"] = repo
    env["FLEET_FILTER_STATE"] = state
    try:
        done = subprocess.run([sys.executable, module_path, "--repo", repo, "--state", state,
                               "check", "--goal", goal, "--json"],
                              capture_output=True, text=True, timeout=300, env=env)
    except subprocess.TimeoutExpired:
        return "unknown", "the predicate check timed out"
    try:
        answer = json.loads(done.stdout)
        verdict = answer.get(goal) or {}
        return verdict.get("state", "unknown"), verdict.get("evidence", "")
    except (ValueError, AttributeError):
        tail = (done.stdout + done.stderr).strip().splitlines()
        return "unknown", "predicate printed no verdict: %s" % (tail[-1] if tail else "exit %d" % done.returncode)


def tree_snapshot(repo):
    """(HEAD sha, {porcelain path: status}) so a pass can name what a session changed."""
    def git(*args):
        """Run one git command in the repository and return its stdout."""
        try:
            return subprocess.run(["git", "-C", repo] + list(args), capture_output=True,
                                  text=True, timeout=60).stdout
        except (OSError, subprocess.TimeoutExpired):
            return ""

    head = git("rev-parse", "HEAD").strip()
    changed = {}
    for line in git("status", "--porcelain").splitlines():
        if len(line) > 3:
            changed[line[3:]] = line[:2].strip()
    return head, changed


def changed_paths(before, after):
    """Paths that differ between two tree snapshots, including commits made in between."""
    head_before, files_before = before
    head_after, files_after = after
    names = set()
    for path, status in files_after.items():
        if files_before.get(path) != status:
            names.add(path)
    for path in files_before:
        if path not in files_after:
            names.add(path)
    if head_before != head_after:
        names.add("HEAD %s..%s" % (head_before[:8], head_after[:8]))
    return sorted(names)


def record_attempt(repo, state, entry):
    """Append one attempt row to the journal's dispatch stream through bin/journal.py."""
    path = os.path.join(repo, "bin", "journal.py")
    if not os.path.exists(path):
        path = os.path.join(REPO, "bin", "journal.py")
    try:
        spec = importlib.util.spec_from_file_location("unstick_journal", path)
        journal = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(journal)
        journal.append("dispatch", entry, state=state)
    except Exception as error:
        print("unstick: could not write the journal row: %s" % error, file=sys.stderr)
    return entry


def finish_episode(goals, state, goal, attempt, outcome, now, first_violated_at=None):
    """Update the goal's episode after an attempt: attempts, backoff, or a visible stuck record.

    `first_violated_at` is carried in because a predicate-changed attempt ran the live check, and a
    live check that reads satisfied clears the violation clock - the predicate lied, not the goal.
    """
    if outcome == "ran":
        return
    episode = goals.load_episode(state, goal)
    episode["goal"] = goal
    episode["attempts"] = attempt
    episode["last_attempt_at"] = _iso(now)
    episode["next_attempt_at"] = _iso(now + goals.BACKOFF_BASE_SECONDS * (2 ** (attempt - 1)))
    if attempt >= goals.MAX_ATTEMPTS:
        episode["stuck_at"] = _iso(now)
    if first_violated_at:
        episode["first_violated_at"] = first_violated_at
    elif not episode.get("first_violated_at"):
        episode["first_violated_at"] = _iso(now)
    episode["last_verdict"] = "violated"
    goals.save_episode(state, goal, episode)


def select_goal(goals, state, repo, now, only=None):
    """Refresh the goal verdicts and return the one goal to repair now, or None."""
    results = goals.check_all(repo=repo, state=state, now=now)
    goals.update_episodes(results, state=state, now=now)
    candidates = goals.stalled(state, now=now, goal=only)
    if candidates:
        return candidates[0], results
    if only and results.get(only) and results[only].state == goals.VIOLATED:
        episode = goals.load_episode(state, only)
        return ({
            "goal": only,
            "title": goals.goal_spec(only)["title"],
            "first_violated_at": episode.get("first_violated_at"),
            "age_seconds": 0,
            "attempts": int(episode.get("attempts") or 0),
            "evidence": results[only].evidence,
        }, results)
    return None, results


def main(argv=None):
    """CLI entry point: pick one stalled goal, pin, launch one session, verify, record."""
    parser = argparse.ArgumentParser(description="Work one stalled loop goal with a bounded session")
    parser.add_argument("--dry-run", action="store_true", help="print selection and prompt, spawn nothing")
    parser.add_argument("--goal", default=None, help="consider only this goal")
    parser.add_argument("--repo", default=None)
    parser.add_argument("--state", default=None)
    parser.add_argument("--timeout", type=int, default=SESSION_TIMEOUT)
    args = parser.parse_args(argv)
    repo = os.path.abspath(args.repo or REPO)
    state = state_dir(args.state)
    now = time.time()
    try:
        goals = goals_module(repo)
    except SystemExit as error:
        print(str(error), file=sys.stderr)
        return 2
    if args.goal and goals.goal_spec(args.goal) is None:
        print("unstick: unknown goal %r" % args.goal, file=sys.stderr)
        return 2
    try:
        choice, _results = select_goal(goals, state, repo, now, only=args.goal)
    except Exception as error:
        print("unstick: the goal check could not run: %s" % error, file=sys.stderr)
        return 2
    if choice is None:
        print("unstick: no stalled goal")
        return 0
    goal = choice["goal"]
    repairs = pre_repair(goal, repo, state)
    if repairs:
        verdict = goals.check_all(repo=repo, state=state, now=time.time(), only=goal)[goal]
        goals.update_episodes({goal: verdict}, state=state, now=time.time())
        if verdict.state == goals.SATISFIED:
            print("unstick: %s recovered by deterministic pre-repair (%s)" % (goal, "; ".join(repairs)))
            return 0
    episode = goals.load_episode(state, goal)
    original_first = episode.get("first_violated_at")
    attempt = int(episode.get("attempts") or 0) + 1
    pin_dir = pin_predicate(repo, state, goal, attempt)
    prompt = build_prompt(goal, episode, attempt, pin_dir, repo, state,
                          evidence_paths(goal, repo, state),
                          _prior_attempts(goals, state, goal))
    if args.dry_run:
        print("unstick: would work goal %s (attempt %d of %d, violated for %ds)" % (
            goal, attempt, goals.MAX_ATTEMPTS, choice["age_seconds"]))
        print("unstick: pinned %s" % pin_dir)
        print(prompt)
        return 0
    pi_bin = resolve_pi_binary()
    if not pi_bin:
        print("unstick: no pi binary (set PI_BIN or install pi); cannot look", file=sys.stderr)
        return 2
    spent, ceiling = budget_status(state, now)
    if spent is None:
        print("unstick: the unstick budget counter is unreadable; cannot look", file=sys.stderr)
        return 2
    if spent >= ceiling:
        print("unstick: unstick budget spent today (%d/%d); not starting a session" % (spent, ceiling),
              file=sys.stderr)
        return 3
    lock = acquire_shared_lock(state)
    if lock is None:
        print("unstick: another shared-checkout session is running; not starting a session",
              file=sys.stderr)
        return 75
    try:
        spend_budget(state, ceiling, now)
        record_attempt(repo, state, {"at": _iso(now), "lane": "unstick", "kind": "schedule", "goal": goal,
                               "attempt": attempt, "outcome": "started", "detail": choice["evidence"]})
        log_path = os.path.join(
            os.environ.get("FLEET_FILTER_LOG_DIR") or os.path.join(repo, "tmp", "worker-logs"),
            "unstick-%s-%s.log" % (goal, time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now))))
        before = tree_snapshot(repo)
        code, stalled = spawn_session(prompt, repo, state, log_path, args.timeout, pi_bin)
        pinned_state, pinned_evidence = run_predicate(os.path.join(pin_dir, "goals.py"), goal, repo, state)
        live_state = pinned_state
        if pinned_state != goals.SATISFIED:
            live_state, _live_evidence = run_predicate(os.path.join(repo, "bin", "goals.py"), goal,
                                                       repo, state)
        if pinned_state == goals.SATISFIED:
            outcome = "ran"
        elif live_state == goals.SATISFIED:
            outcome = "predicate-changed"
        else:
            outcome = "failed"
        after = tree_snapshot(repo)
        changed = changed_paths(before, after)
        finished = time.time()
        finish_episode(goals, state, goal, attempt, outcome, finished, original_first)
        prefix = "predicate-changed: " if outcome == "predicate-changed" else ""
        detail = "%s%s (pinned: %s; %s)" % (
            prefix, pinned_evidence[:160], pinned_state,
            "session stalled" if stalled else "session exit %d" % code)
        record_attempt(repo, state, {
            "at": _iso(finished), "lane": "unstick", "kind": "schedule", "goal": goal,
            "attempt": attempt, "outcome": outcome, "exit": code, "detail": detail,
            "log": log_path, "changed": changed,
        })
        if outcome == "ran":
            print("unstick: %s satisfied after attempt %d" % (goal, attempt))
            return 0
        if outcome == "predicate-changed":
            print("unstick: %s is still violated under the pinned predicate; the live predicate reads "
                  "satisfied after this session changed it (counted as a failed attempt)" % goal)
            return 1
        print("unstick: %s is still violated after attempt %d; next retry is recorded" % (goal, attempt))
        return 1
    finally:
        try:
            lock.close()
        except OSError:
            pass


if __name__ == "__main__":
    sys.exit(main())
