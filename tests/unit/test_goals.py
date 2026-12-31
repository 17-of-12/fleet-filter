"""The goals reader: nine deterministic verdicts, episodes that keep the violation clock, and certify.

These cases pin the contract bin/unstick.py relies on: a goal answers satisfied/violated/suppressed/
unknown (never yes or no when it could not look), an `unknown` sample does not reset the violation
clock or advance it, and `certify` measures a continuous stretch of good samples rather than a
"no lane failure" proxy.
"""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GOALS_PATH = os.path.join(REPO, "bin", "goals.py")


def load_goals():
    """Load bin/goals.py fresh so each test starts with no cached helper modules."""
    spec = importlib.util.spec_from_file_location("goals_under_test", GOALS_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def done(returncode=0, stdout="", stderr=""):
    """A CompletedProcess stand-in for tests that inject measurements."""
    return types.SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


class FakeLeases(object):
    """Lease reader over a scratch directory, where `held` records carry the holder sentence."""

    def __init__(self, state):
        """Remember the scratch state root the fake leases live under."""
        self.state = state

    def leases_dir(self, state=None):
        """The scratch leases directory."""
        return os.path.join(state or self.state, "leases")

    def read_lease(self, resource, state=None):
        """Read one fake lease file; missing is nobody holding it."""
        path = os.path.join(self.leases_dir(state), resource + ".json")
        if not os.path.exists(path):
            return None, None
        with open(path) as handle:
            return json.load(handle), None

    def lease_state(self, record, when=None):
        """A fake lease binds while its `held` field is true."""
        record = record or {}
        return bool(record.get("held")), record.get("reason", "held by test")


class FakeOpsWatch(object):
    """The measurement library with each function replaceable per test."""

    GATEWAY_BINARY = "/nonexistent/gateway"
    GATEWAY_UNVERIFIED = "no artifact record to compare"

    def __init__(self):
        """Start every fake measurement in its neutral, passing configuration."""
        self.api_answers = {}
        self.api_error = None
        self.lag = (0, "a" * 40)
        self.lag_error = None
        self.gateway = []
        self.gateway_error = None
        self.timer_states = {}
        self.failed = set()

    def api(self, path):
        """Answer from the configured table, or raise the configured error."""
        if self.api_error:
            raise self.api_error
        answer = self.api_answers.get(path, {})
        if isinstance(answer, Exception):
            raise answer
        return answer

    def check_public_lag(self):
        """The configured public lag, or raise."""
        if self.lag_error:
            raise self.lag_error
        return self.lag

    def check_gateway_binary(self, artifacts_dir=None, binary_path=None):
        """The configured gateway findings, or raise."""
        if self.gateway_error:
            raise self.gateway_error
        return list(self.gateway)

    def unit_state(self, unit):
        """The configured unit state, default active."""
        return self.timer_states.get(unit, "active")

    def systemctl(self, *args):
        """Return 'failed' for units the test marked failed."""
        target = args[-1] if args else ""
        return "failed" if target in self.failed else ""


class FakeFriction(object):
    """A folded friction ledger over a list of records the test supplies."""

    def __init__(self):
        """Start with an empty ledger and no read error."""
        self.records = []
        self.error = None

    def read(self, path=None):
        """Return the records, or raise the configured error."""
        if self.error:
            raise self.error
        return list(self.records)

    def fold(self, records):
        """Last record per id wins, the same fold bin/friction.py uses."""
        folded = {}
        for record in records:
            item = dict(folded.get(record.get("id"), {}))
            item.update(record)
            folded[record.get("id")] = item
        return folded


class FakeJournal(object):
    """A journal whose dispatch stream is the list the test set."""

    def __init__(self, rows=None):
        """Hold the dispatch rows the fake journal answers with."""
        self.dispatch = list(rows or [])

    def rows(self, stream, state=None):
        """Only the dispatch stream exists in this fake."""
        return list(self.dispatch) if stream == "dispatch" else []


class FakeLoopUnits(object):
    """The loop-units module reduced to one timer pair the test controls."""

    TIMERS = (("fleet-filter-test.timer", "fleet-filter-test.service"),)

    def units(self):
        """Timer names the registry says exist."""
        return ("fleet-filter-test.timer",)


class FakeRegistry(object):
    """No dispatch-driven timers, so every timer is judged on its own state."""

    def dispatch_driven(self):
        """An empty dispatch-driven set."""
        return ()


class GoalCase(unittest.TestCase):
    """Scratch state and repo plus fakes for the external measurements one goal reads."""

    def setUp(self):
        """Create the scratch tree and inject the fake helper modules."""
        self.tmp = tempfile.mkdtemp(prefix="goals-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = os.path.join(self.tmp, "state")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.state)
        os.makedirs(self.repo)
        self.goals = load_goals()
        self.ow = FakeOpsWatch()
        self.journal = FakeJournal()
        self.leases = FakeLeases(self.state)
        self.friction = FakeFriction()
        self.goals._HELPERS.update({
            "ops-watch": self.ow,
            "journal": self.journal,
            "leases": self.leases,
            "loop-units": FakeLoopUnits(),
            "lane-registry": FakeRegistry(),
            "friction": self.friction,
            "friction-gate": types.SimpleNamespace(PARK_DAYS=14),
        })
        self.now = 1800000000.0

    def hold_lease(self, resource, held=True, reason="held by test"):
        """Write one fake lease record so _held_leases sees it."""
        directory = os.path.join(self.state, "leases")
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, resource + ".json"), "w") as handle:
            json.dump({"held": held, "reason": reason}, handle)

    def run_check(self, name):
        """Run one goal's check against the scratch tree."""
        return self.goals.check_all(repo=self.repo, state=self.state, now=self.now, only=name)[name]


class ReachabilityAndPublish(GoalCase):
    """Goals 1 and 2: the senses, and whether the public tree matches HEAD."""

    def test_github_reachable_is_bad_when_the_token_cannot_mint(self):
        """An unreachable GitHub is a violated senses goal with the error as evidence."""
        self.ow.api_error = RuntimeError("cannot mint a token: exit 1")
        verdict = self.run_check("github-reachable")
        self.assertEqual("violated", verdict.state)
        self.assertIn("cannot mint a token", verdict.evidence)

    def test_published_current_is_satisfied_at_zero_lag(self):
        """A published stamp naming current HEAD is the settled state and reports no evidence of lag."""
        verdict = self.run_check("published-current")
        self.assertEqual("satisfied", verdict.state)

    def test_published_current_violation_names_the_lag(self):
        """Behind with no explanation is a violation naming how far behind."""
        self.ow.lag = (4, "b" * 40)
        verdict = self.run_check("published-current")
        self.assertEqual("violated", verdict.state)
        self.assertIn("4 commit(s) behind", verdict.evidence)
        self.assertIn("bbbbbbbbbbbb", verdict.evidence)

    def test_published_current_is_suppressed_by_an_open_release_pull_request(self):
        """An open release pull request is the by-design wait that must not trigger a repair
        session, because review of that PR is what publishes."""
        self.ow.lag = (1, "b" * 40)
        self.ow.api_answers["/pulls?state=open&per_page=50"] = [
            {"number": 196, "head": {"ref": "release/cve-2026-143945"}}]
        verdict = self.run_check("published-current")
        self.assertEqual("suppressed", verdict.state)
        self.assertIn("#196", verdict.evidence)

    def test_published_current_is_suppressed_by_a_live_checkout_lease(self):
        """A pass that holds the checkout is already publishing; the gap is not stalled yet."""
        self.ow.lag = (2, "b" * 40)
        self.hold_lease("checkout", reason="held by dispatch")
        verdict = self.run_check("published-current")
        self.assertEqual("suppressed", verdict.state)
        self.assertIn("checkout", verdict.evidence)

    def test_published_current_is_suppressed_by_a_recent_deferred_publish(self):
        """A publish-drift that deferred on exit 75 in the last half hour is waiting, not stuck."""
        self.ow.lag = (2, "b" * 40)
        stamp = self.goals._iso(self.now - 600)
        self.journal.dispatch = [
            {"at": stamp, "lane": "publish-drift", "outcome": "deferred", "detail": "gate 75"}]
        verdict = self.run_check("published-current")
        self.assertEqual("suppressed", verdict.state)
        self.assertIn("deferred", verdict.evidence)

    def test_published_current_is_unknown_when_the_lag_cannot_be_measured(self):
        """An unmeasurable lag is unknown, never a satisfied tree: the stamp could not be read from the public API."""
        self.ow.lag = None
        verdict = self.run_check("published-current")
        self.assertEqual("unknown", verdict.state)


class PullRequestsAndQueues(GoalCase):
    """Goals 3, 4 and 5: open PR verdicts, queued work movement and friction parking."""

    def test_pr_verdicts_satisfied_when_every_open_pr_has_an_agent_review(self):
        """A verdict check-run on the head settles the pull request and names no violation."""
        self.ow.api_answers["/pulls?state=open&per_page=50"] = [
            {"number": 12, "head": {"sha": "cafe"}, "updated_at": "2026-12-23T00:00:00Z"}]
        self.ow.api_answers["/commits/cafe/check-runs?per_page=100"] = {
            "check_runs": [{"name": "agent-review", "conclusion": "success"}]}
        verdict = self.run_check("pr-verdicts")
        self.assertEqual("satisfied", verdict.state)

    def test_pr_verdicts_violated_when_a_stale_pr_has_no_verdict(self):
        """An open pull request idle for hours with no agent-review check-run on its head is a stall."""
        self.ow.api_answers["/pulls?state=open&per_page=50"] = [
            {"number": 12, "head": {"sha": "cafe"}, "updated_at": "2026-12-22T00:00:00Z"}]
        self.ow.api_answers["/commits/cafe/check-runs?per_page=100"] = {"check_runs": []}
        verdict = self.run_check("pr-verdicts")
        self.assertEqual("violated", verdict.state)
        self.assertIn("#12", verdict.evidence)

    def test_pr_verdicts_is_suppressed_by_a_fresh_pr_and_a_live_review(self):
        """A push updated less than an hour ago is inside the review window; a live review lease also suppresses it."""
        fresh = self.goals._iso(self.now - 300)
        self.ow.api_answers["/pulls?state=open&per_page=50"] = [
            {"number": 12, "head": {"sha": "cafe"}, "updated_at": fresh}]
        self.ow.api_answers["/commits/cafe/check-runs?per_page=100"] = {"check_runs": []}
        self.assertEqual("suppressed", self.run_check("pr-verdicts").state)
        self.hold_lease("lane:pr-review", reason="pr-review running")
        self.assertEqual("suppressed", self.run_check("pr-verdicts").state)

    def test_queue_moving_satisfied_when_empty_and_violated_when_items_sit_or_park(self):
        """Empty is satisfied; a fresh queued item is satisfied; an old queued item or a blocked item is a violation."""
        self.assertEqual("satisfied", self.run_check("queue-moving").state)
        queue = os.path.join(self.state, "workqueue")
        os.makedirs(queue)
        item = os.path.join(queue, "CVE-2026-0001.json")
        with open(item, "w") as handle:
            json.dump({"cve": "CVE-2026-0001"}, handle)
        os.utime(item, (self.now - 100, self.now - 100))
        self.assertEqual("satisfied", self.run_check("queue-moving").state)
        os.utime(item, (self.now - 7 * 3600, self.now - 7 * 3600))
        verdict = self.run_check("queue-moving")
        self.assertEqual("violated", verdict.state)
        self.assertIn("CVE-2026-0001", verdict.evidence)

    def test_queue_moving_violated_when_an_item_is_in_blocked_or_a_record_is_parked(self):
        """A park is work stopped, not a resting state: an item in blocked/ is itself the finding, with the id named."""
        queue = os.path.join(self.state, "workqueue")
        os.makedirs(os.path.join(queue, "blocked"))
        with open(os.path.join(queue, "blocked", "CVE-2026-0002.json"), "w") as handle:
            json.dump({}, handle)
        verdict = self.run_check("queue-moving")
        self.assertEqual("violated", verdict.state)
        self.assertIn("CVE-2026-0002", verdict.evidence)

    def test_queue_moving_is_suppressed_by_a_live_worker_or_a_spent_budget(self):
        """A running worker lease or a spent daily budget is a stated reason not to launch another repair session."""
        self.hold_lease("lane:cve-worker", reason="worker running")
        self.assertEqual("suppressed", self.run_check("queue-moving").state)
        os.remove(os.path.join(self.state, "leases", "lane:cve-worker.json"))
        day = self.goals.time.strftime("%Y-%m-%d", self.goals.time.gmtime(self.now))
        os.makedirs(os.path.join(self.state, "budget"))
        with open(os.path.join(self.state, "budget", "%s-worker.json" % day), "w") as handle:
            json.dump({"spent": 12, "ceiling": 12}, handle)
        self.assertEqual("suppressed", self.run_check("queue-moving").state)

    def test_friction_moving_violated_only_when_an_item_has_been_parked_a_day(self):
        """Parking a friction item is normal on its first day; past 24 hours no budget reset has moved it."""
        self.assertEqual("satisfied", self.run_check("friction-moving").state)
        blocked = os.path.join(self.state, "friction-queue", "blocked")
        os.makedirs(blocked)
        item = os.path.join(blocked, "friction-50.json")
        with open(item, "w") as handle:
            json.dump({}, handle)
        os.utime(item, (self.now - 3600, self.now - 3600))
        self.assertEqual("satisfied", self.run_check("friction-moving").state)
        os.utime(item, (self.now - 25 * 3600, self.now - 25 * 3600))
        verdict = self.run_check("friction-moving")
        self.assertEqual("violated", verdict.state)
        self.assertIn("friction-50", verdict.evidence)


class FrictionParkPolicy(GoalCase):
    """A gate low-evidence defer park is a stated 14-day wait, not dead work; a done park is stale."""

    def blocked(self, item_id, mtime):
        """Write a blocked queue file and set its mtime."""
        blocked = os.path.join(self.state, "friction-queue", "blocked")
        os.makedirs(blocked, exist_ok=True)
        path = os.path.join(blocked, "friction-%d.json" % item_id)
        with open(path, "w") as handle:
            json.dump({"friction_id": item_id, "id": "friction-%d" % item_id}, handle)
        os.utime(path, (mtime, mtime))
        return path

    def defer(self, item_id, decided_at):
        """A folded ledger defer record for a gate park."""
        self.friction.records = [{"id": item_id, "decision": "defer",
                                  "decided_at": self.goals._iso(decided_at)}]

    def test_a_fresh_low_evidence_park_is_a_policy_wait(self):
        """A defer park inside PARK_DAYS satisfies the goal and names its age and expiry."""
        self.defer(50, self.now - 2 * 86400)
        self.blocked(50, self.now - 25 * 3600)
        verdict = self.run_check("friction-moving")
        self.assertEqual("satisfied", verdict.state)
        self.assertIn("friction-50", verdict.evidence)
        self.assertIn("14d policy", verdict.evidence)

    def test_a_park_past_its_expiry_is_a_violation(self):
        """Past PARK_DAYS plus the audit grace the gate is not disposing it."""
        self.defer(50, self.now - 14 * 86400 - 3 * 3600)
        self.blocked(50, self.now - 14 * 86400 - 3 * 3600)
        verdict = self.run_check("friction-moving")
        self.assertEqual("violated", verdict.state)
        self.assertIn("past the 14d expiry", verdict.evidence)

    def test_a_done_park_still_in_blocked_is_a_violation(self):
        """A ledger done item whose blocked file lingers must be retired by the audit."""
        self.friction.records = [{"id": 50, "decision": "defer", "action": "done",
                                  "decided_at": self.goals._iso(self.now - 3 * 86400)}]
        self.blocked(50, self.now - 3 * 86400)
        verdict = self.run_check("friction-moving")
        self.assertEqual("violated", verdict.state)
        self.assertIn("closed in the ledger but still parked", verdict.evidence)

    def test_a_vanished_defer_park_is_a_violation(self):
        """A defer record with no blocked file was deleted without a disposition."""
        self.defer(50, self.now - 3600)
        verdict = self.run_check("friction-moving")
        self.assertEqual("violated", verdict.state)
        self.assertIn("vanished without a disposition", verdict.evidence)

    def test_an_unreadable_ledger_is_unknown(self):
        """The SystemExit contract of friction.read becomes unknown, never a crash."""
        self.friction.error = SystemExit(2)
        self.assertEqual("unknown", self.run_check("friction-moving").state)


class RuntimeAndGateway(GoalCase):
    """Goals 6 and 7: installed runtime and the gateway binary are what the source says."""

    def test_runtime_installed_satisfied_and_violated(self):
        """A matching runtime with active timers passes; an inactive one is named."""
        self.goals._run = lambda *args, **kwargs: done(0)
        self.assertEqual("satisfied", self.run_check("runtime-installed").state)
        self.ow.timer_states["fleet-filter-test.timer"] = "inactive"
        verdict = self.run_check("runtime-installed")
        self.assertEqual("violated", verdict.state)
        self.assertIn("fleet-filter-test.timer is inactive", verdict.evidence)

    def test_runtime_installed_violated_on_an_installed_copy_differing(self):
        """install-runtime --check exit 1 is the disagreement in the strongest form, and the
        differing path is quoted."""
        self.goals._run = lambda *args, **kwargs: done(1, "", "install-runtime: differs: /usr/local/sbin/x")
        verdict = self.run_check("runtime-installed")
        self.assertEqual("violated", verdict.state)
        self.assertIn("differs", verdict.evidence)

    def test_runtime_installed_suppresses_an_install_window_under_a_lease_not_a_failed_unit(self):
        """Under a live pass, install-runtime differences are the lane-end window; a failed unit still names itself."""
        self.goals._run = lambda *args, **kwargs: done(1, "", "install-runtime: differs: /usr/local/sbin/x")
        self.hold_lease("checkout", reason="dispatch:1")
        verdict = self.run_check("runtime-installed")
        self.assertEqual("suppressed", verdict.state)
        self.assertIn("installing at lane end", verdict.evidence)
        os.remove(os.path.join(self.state, "leases", "checkout.json"))
        self.hold_lease("lane:unstick", reason="unstick session")
        self.assertEqual("suppressed", self.run_check("runtime-installed").state)
        os.remove(os.path.join(self.state, "leases", "lane:unstick.json"))
        self.goals._run = lambda *args, **kwargs: done(0)
        self.ow.failed.add("fleet-filter-test.service")
        verdict = self.run_check("runtime-installed")
        self.assertEqual("violated", verdict.state)
        self.assertIn("fleet-filter-test.service", verdict.evidence)
        self.hold_lease("checkout", reason="dispatch:1")
        verdict = self.run_check("runtime-installed")
        self.assertEqual("violated", verdict.state)
        self.assertIn("fleet-filter-test.service", verdict.evidence)

    def test_runtime_installed_reports_pending_for_uncommitted_work(self):
        """FF-02/A2: a dirty working tree is pending work, not a violation.

        --check now compares installed files to the committed tree, so a passing check plus uncommitted
        tracked edits is the next commit's work in flight: the goal reports it as pending (a stated
        wait) instead of the false violation a working-tree comparison used to produce.
        """
        self.goals._run = lambda *args, **kwargs: done(0, " M bin/some-script.py\n")
        verdict = self.run_check("runtime-installed")
        self.assertEqual("suppressed", verdict.state)
        self.assertIn("pending commit", verdict.evidence)
        self.assertIn("matches the committed tree", verdict.evidence)

    def test_pending_work_does_not_excuse_a_failed_unit_or_an_inactive_timer(self):
        """The pending excuse covers the installation only: timers and units are judged as before."""
        self.goals._run = lambda *args, **kwargs: done(0, " M bin/some-script.py\n")
        self.ow.timer_states["fleet-filter-test.timer"] = "inactive"
        verdict = self.run_check("runtime-installed")
        self.assertEqual("violated", verdict.state)
        self.assertIn("fleet-filter-test.timer is inactive", verdict.evidence)
        self.ow.timer_states["fleet-filter-test.timer"] = "active"
        self.ow.failed.add("fleet-filter-test.service")
        verdict = self.run_check("runtime-installed")
        self.assertEqual("violated", verdict.state)
        self.assertIn("fleet-filter-test.service", verdict.evidence)

    def test_runtime_installed_stays_violated_when_the_committed_tree_differs(self):
        """A dirty tree does not launder a real disagreement: --check exit 1 is still the violation."""
        self.goals._run = lambda *args, **kwargs: done(
            1, "install-runtime: 1 tracked file(s) carry uncommitted edits: pending commit, "
               "not a reason to install\ninstall-runtime: differs: /usr/local/sbin/x", "")
        verdict = self.run_check("runtime-installed")
        self.assertEqual("violated", verdict.state)
        self.assertIn("differs", verdict.evidence)

    def test_gateway_current_maps_findings_unverified_and_missing(self):
        """A finding is violated, the unverified marker is unknown, a missing binary is suppressed."""
        self.assertEqual("suppressed", self.run_check("gateway-current").state)
        binary = os.path.join(self.tmp, "fleet-filter-gateway")
        with open(binary, "w") as handle:
            handle.write("x")
        self.ow.GATEWAY_BINARY = binary
        self.assertEqual("satisfied", self.run_check("gateway-current").state)
        self.ow.gateway = ["installed gateway was built from source 11111111, current source is 22222222"]
        verdict = self.run_check("gateway-current")
        self.assertEqual("violated", verdict.state)
        self.assertIn("installed gateway", verdict.evidence)
        self.ow.gateway = [self.ow.GATEWAY_UNVERIFIED]
        self.assertEqual("unknown", self.run_check("gateway-current").state)


class GateAndPush(GoalCase):
    """Goals 8 and 9: the gate on the tree, and origin/main carrying HEAD."""

    def test_gate_green_caches_one_run_per_tree(self):
        """A passing gate satisfies; the second check reuses the cache instead of running it again."""
        calls = []

        def fake_gate(repo):
            """Record one gate invocation and answer green."""
            calls.append(repo)
            return 0, "result: all checks passed"

        self.goals._worktree_key = lambda repo: ("a" * 40, "clean")
        self.goals.run_gate = fake_gate
        self.assertEqual("satisfied", self.run_check("gate-green").state)
        self.assertEqual("satisfied", self.run_check("gate-green").state)
        self.assertEqual(1, len(calls))

    def test_an_unmeasured_gate_run_is_not_cached(self):
        """Exit 75 is contention, not a verdict: the next check must run the gate again."""
        calls = []

        def contended_gate(repo):
            """Answer exit 75 first, then a measured pass."""
            calls.append(repo)
            return (75, "rust: cargo lock") if len(calls) == 1 else (0, "result: all checks passed")

        self.goals._worktree_key = lambda repo: ("a" * 40, "clean")
        self.goals.run_gate = contended_gate
        self.assertEqual("unknown", self.run_check("gate-green").state)
        self.assertEqual("satisfied", self.run_check("gate-green").state)
        self.assertEqual(2, len(calls))

    def test_gate_green_violated_unknown_and_suppressed(self):
        """Exit 1 is a finding with the tail; 75 is unmeasured; a held checkout suppresses the run."""
        self.goals._worktree_key = lambda repo: ("a" * 40, "clean")
        self.goals.run_gate = lambda repo: (1, "python: test_x.py FAIL")
        verdict = self.run_check("gate-green")
        self.assertEqual("violated", verdict.state)
        self.assertIn("test_x.py FAIL", verdict.evidence)
        cache = os.path.join(self.state, "goals", "gate.cache.json")
        if os.path.exists(cache):
            os.remove(cache)
        self.goals.run_gate = lambda repo: (75, "rust: cargo lock")
        self.assertEqual("unknown", self.run_check("gate-green").state)
        if os.path.exists(cache):
            os.remove(cache)
        self.hold_lease("checkout", reason="held by dispatch")
        self.assertEqual("suppressed", self.run_check("gate-green").state)

    def test_private_pushed_satisfied_violated_unknown_and_suppressed(self):
        """A zero commit count satisfies the goal, being ahead violates it, and a fetch that cannot
        run is unknown - with a lease held as without one (friction-250)."""
        def git_satisfied(repo, *args, **kwargs):
            """A fetch that works and a HEAD level with origin/main."""
            if args[0] == "fetch":
                return done(0)
            return done(0, "0\n")

        self.goals._git = git_satisfied
        self.assertEqual("satisfied", self.run_check("private-pushed").state)

        def git_ahead(repo, *args, **kwargs):
            """A fetch that works and a HEAD three commits ahead."""
            if args[0] == "fetch":
                return done(0)
            return done(0, "3\n")

        self.goals._git = git_ahead
        verdict = self.run_check("private-pushed")
        self.assertEqual("violated", verdict.state)
        self.assertIn("3 commit(s)", verdict.evidence)

        def git_unreachable(repo, *args, **kwargs):
            """A fetch that cannot reach origin."""
            return done(128, "", "fatal: no remote")

        self.goals._git = git_unreachable
        self.assertEqual("unknown", self.run_check("private-pushed").state)
        # A fetch that could not run stays unknown under a live lease instead of becoming an excuse
        # for it: the old check answered suppressed here without measuring anything at all.
        self.hold_lease("checkout", reason="held by dispatch")
        self.assertEqual("unknown", self.run_check("private-pushed").state)

    def test_private_pushed_measures_the_fact_before_any_lease_decides_it(self):
        """friction-250: a level HEAD is satisfied whatever is held, and a gap is excused only by a
        resource that can hold a commit in this checkout - the reason names that resource."""
        def git_answer(count):
            """Build the git fake that answers one fetch and the given ahead-count."""
            def git(repo, *args, **kwargs):
                """A fetch that works, then the configured rev-list count."""
                return done(0) if args[0] == "fetch" else done(0, "%d\n" % count)

            return git

        def hold_only(resource, reason):
            """Hold exactly one lease, dropping whatever the previous case left behind."""
            directory = os.path.join(self.state, "leases")
            for existing in sorted(os.listdir(directory)):
                os.remove(os.path.join(directory, existing))
            self.hold_lease(resource, reason=reason)

        # The live host on 2026-12-30 held checkout, lane:cve-worker and lane:friction while HEAD
        # equalled origin/main, and the goal answered suppressed with the fact at 0 commits ahead:
        # six hours of that answer is a violation no session can clear. The measurement comes first.
        self.goals._git = git_answer(0)
        for resource in ("checkout", "lane:cve-worker", "lane:friction"):
            self.hold_lease(resource, reason="dispatch:1")
        self.assertEqual("satisfied", self.run_check("private-pushed").state)

        # A gap is judged, and excused only by the leases that can put a commit in this checkout.
        self.goals._git = git_answer(3)
        for resource in self.goals.PRIVATE_PUSH_RESOURCES:
            hold_only(resource, "dispatch:1")
            verdict = self.run_check("private-pushed")
            self.assertEqual("suppressed", verdict.state)
            self.assertIn(resource, verdict.evidence)
        # A lane that never commits here cannot explain this checkout being ahead.
        hold_only("lane:publish-drift", "dispatch:1")
        self.assertEqual("violated", self.run_check("private-pushed").state)


    def test_gate_green_is_suppressed_while_an_unstick_session_is_running(self):
        """A live repair session holds the checkout lock, and a gate it cannot see is not a verdict."""
        self.goals._worktree_key = lambda repo: ("e" * 40, "clean")

        def no_gate(repo):
            """The gate must not run while the unstick session holds the checkout."""
            raise AssertionError("the gate ran behind a live unstick session")

        self.goals.run_gate = no_gate
        self.hold_lease("lane:unstick", reason="unstick session running")
        verdict = self.run_check("gate-green")
        self.assertEqual("suppressed", verdict.state)
        self.assertIn("unstick", verdict.evidence)

    def test_a_tree_that_moves_during_the_gate_is_not_measured(self):
        """A commit that lands while the gate runs invalidates its answer, and nothing is cached."""
        calls = {"n": 0}

        def moving(repo):
            """The pre-gate key the first time, and the moved key every time after."""
            calls["n"] += 1
            return ("f" * 40, "before" if calls["n"] == 1 else "after")

        self.goals._worktree_key = moving
        self.goals.run_gate = lambda repo: (0, "result: all checks passed")
        verdict = self.run_check("gate-green")
        self.assertEqual("unknown", verdict.state)
        self.assertIn("the tree moved", verdict.evidence)
        self.assertFalse(os.path.exists(os.path.join(self.state, "goals", "gate.cache.json")))

    def test_record_gate_records_a_measured_answer_for_the_current_tree(self):
        """The handoff from the drift lane writes a cache entry the next check consumes without running."""
        self.goals._worktree_key = lambda repo: ("0" * 40, "handoff")

        def no_gate(repo):
            """A recorded answer exists, so the gate must not run a second time."""
            raise AssertionError("the gate ran although its answer was recorded")

        self.goals.run_gate = no_gate
        self.goals._write_gate_cache(self.state, "0" * 40, "handoff", 1,
                                     "python: test_x.py FAIL", self.now)
        verdict = self.goals.check_gate_green(self.repo, self.state, self.now)
        self.assertEqual("violated", verdict.state)
        self.assertIn("test_x.py FAIL", verdict.evidence)
        self.goals._write_gate_cache(self.state, "0" * 40, "handoff", 0,
                                     "result: all checks passed", self.now)
        verdict = self.goals.check_gate_green(self.repo, self.state, self.now)
        self.assertEqual("satisfied", verdict.state)
        self.assertIn("00000000", verdict.evidence)

    def _git_repo_with_one_commit(self):
        """Make the scratch repo a git checkout with one commit, so HEAD is readable."""
        subprocess.run(["git", "init", "-q", self.repo], check=True)
        with open(os.path.join(self.repo, "file.txt"), "w") as handle:
            handle.write("one\n")
        subprocess.run(["git", "-C", self.repo, "add", "file.txt"], check=True)
        subprocess.run(["git", "-C", self.repo, "-c", "user.email=t@example.com",
                        "-c", "user.name=t", "commit", "-qm", "init"], check=True)
        return subprocess.run(["git", "-C", self.repo, "rev-parse", "HEAD"],
                              capture_output=True, text=True, check=True).stdout.strip()

    def test_worktree_key_ignores_untracked_files_and_sees_tracked_changes(self):
        """The cache key names the tracked tree: scratch files cannot invalidate a gate answer."""
        head = self._git_repo_with_one_commit()
        base = self.goals._worktree_key(self.repo)
        self.assertEqual(head, base[0])
        scratch = os.path.join(self.repo, "untracked-scratch.tmp")
        with open(scratch, "w") as handle:
            handle.write("scratch\n")
        self.assertEqual(base, self.goals._worktree_key(self.repo))
        os.remove(scratch)
        with open(os.path.join(self.repo, "file.txt"), "a") as handle:
            handle.write("two\n")
        changed = self.goals._worktree_key(self.repo)
        self.assertEqual(head, changed[0])
        self.assertNotEqual(base[1], changed[1])

    def test_gate_green_reads_only_the_recorded_answer_when_live_gate_is_off(self):
        """The unstick tick must not launch a gate on a cache miss; it answers unknown and names why."""
        self.goals._worktree_key = lambda repo: ("b" * 40, "clean")

        def no_gate(repo):
            """No recorded answer exists, so no live gate may run in this mode."""
            raise AssertionError("the gate ran with allow_live_gate=False")

        self.goals.run_gate = no_gate
        verdict = self.goals.check_all(repo=self.repo, state=self.state, now=self.now,
                                       only="gate-green", allow_live_gate=False)["gate-green"]
        self.assertEqual("unknown", verdict.state)
        self.assertIn("no recorded gate answer", verdict.evidence)

    def test_ignore_own_lease_measures_goals_instead_of_suppressing_them(self):
        """Selecting a goal ignores lane:unstick; the default check still suppresses under it."""
        self.goals._worktree_key = lambda repo: ("c" * 40, "clean")
        self.goals.run_gate = lambda repo: (0, "result: all checks passed")
        self.hold_lease("lane:unstick", reason="own tick")
        self.assertEqual("suppressed", self.run_check("gate-green").state)
        verdicts = self.goals.check_all(repo=self.repo, state=self.state, now=self.now,
                                        only="gate-green",
                                        ignore_resources=("lane:unstick", "checkout"))["gate-green"]
        self.assertEqual("satisfied", verdicts.state)
        self.hold_lease("checkout", reason="unstick pass")
        verdicts = self.goals.check_all(repo=self.repo, state=self.state, now=self.now,
                                        only="gate-green",
                                        ignore_resources=("lane:unstick", "checkout"))["gate-green"]
        self.assertEqual("satisfied", verdicts.state,
                         "--ignore-own-lease must ignore the checkout lease the unstick pass holds")
        os.remove(os.path.join(self.state, "leases", "checkout.json"))

        def git_ahead(repo, *args, **kwargs):
            """A fetch that works and a HEAD two commits ahead of origin/main."""
            return done(0) if args[0] == "fetch" else done(0, "2\n")

        self.goals._git = git_ahead
        # The session's own lease can hold a commit here, so the default answer is an excuse naming
        # it; selecting the goal measures the gap instead (friction-250: with the tree level, the
        # default answer is now satisfied rather than suppressed).
        self.assertEqual("suppressed", self.run_check("private-pushed").state)
        verdict = self.goals.check_all(repo=self.repo, state=self.state, now=self.now,
                                       only="private-pushed",
                                       ignore_resources=("lane:unstick",))["private-pushed"]
        self.assertEqual("violated", verdict.state)
        self.assertIn("2 commit(s)", verdict.evidence)

    def test_record_gate_cli_writes_a_cache_the_next_check_consumes(self):
        """The command form the drift lane calls: a git tree, a measured exit, and a readable cache."""
        head = self._git_repo_with_one_commit()
        env = dict(os.environ, FLEET_FILTER_STATE=self.state, FLEET_FILTER_REPO=self.repo)
        done = subprocess.run([sys.executable, GOALS_PATH, "record-gate", "--exit", "0",
                               "--tail", "check.sh --all passed"],
                              capture_output=True, text=True, env=env)
        self.assertEqual(0, done.returncode, done.stderr)
        cache_path = os.path.join(self.state, "goals", "gate.cache.json")
        with open(cache_path) as handle:
            record = json.load(handle)
        self.assertEqual(head, record["head"])
        self.assertEqual(0, record["exit"])
        # The test's clock is not the host clock: align the sample's timestamp before asking the
        # check to consume it, which is what the next tick's check does in production.
        record["at"] = self.now
        with open(cache_path, "w") as handle:
            json.dump(record, handle)
        self.goals._worktree_key = lambda repo: (head, record["dirty"])

        def no_gate(repo):
            """The recorded answer is consumed, so the gate does not run a second time."""
            raise AssertionError("the gate ran although the drift lane recorded its answer")

        self.goals.run_gate = no_gate
        verdict = self.goals.check_gate_green(self.repo, self.state, self.now)
        self.assertEqual("satisfied", verdict.state)
        self.assertIn("check.sh --all passed", verdict.evidence)

    def test_record_gate_cli_refuses_an_unmeasured_exit(self):
        """Exit 75 is contention, not a verdict, and the CLI refuses it with the deferred-run code."""
        self._git_repo_with_one_commit()
        env = dict(os.environ, FLEET_FILTER_STATE=self.state, FLEET_FILTER_REPO=self.repo)
        done = subprocess.run([sys.executable, GOALS_PATH, "record-gate", "--exit", "75",
                               "--tail", "rust: cargo lock"],
                              capture_output=True, text=True, env=env)
        self.assertEqual(75, done.returncode, done.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.state, "goals", "gate.cache.json")))

    def test_record_gate_cli_exits_two_when_head_is_unreadable(self):
        """A tree whose HEAD cannot be read has no answer to record, and the CLI says so."""
        env = dict(os.environ, FLEET_FILTER_STATE=self.state, FLEET_FILTER_REPO=self.repo)
        done = subprocess.run([sys.executable, GOALS_PATH, "record-gate", "--exit", "0",
                               "--tail", "check.sh --all passed"],
                              capture_output=True, text=True, env=env)
        self.assertEqual(2, done.returncode, done.stderr)


class EpisodesAndStalling(GoalCase):
    """The violation clock, the retry gate, reopen and the aggregate history certify reads."""

    def test_unknown_keeps_the_violation_clock_and_satisfied_clears_attempts(self):
        """An unknown sample is neither progress nor resolution; a satisfied one resets the episode."""
        results = {"queue-moving": self.goals._bad("stuck item")}
        self.goals.update_episodes(results, state=self.state, now=self.now)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual(self.goals._iso(self.now), episode["first_violated_at"])
        self.goals.update_episodes({"queue-moving": self.goals._unknown("cannot look")},
                                   state=self.state, now=self.now + 600)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual(self.goals._iso(self.now), episode["first_violated_at"])
        self.assertEqual("unknown", episode["last_verdict"])
        episode["attempts"] = 2
        self.goals.save_episode(self.state, "queue-moving", episode)
        self.goals.update_episodes({"queue-moving": self.goals._ok("fine")},
                                   state=self.state, now=self.now + 1200)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertIsNone(episode["first_violated_at"])
        self.assertEqual(0, episode["attempts"])

    def test_stalled_respects_grace_backoff_attempts_and_stuck(self):
        """Only an old violation with retry budget and backoff expired is offered to the driver."""
        self.goals.update_episodes({"queue-moving": self.goals._bad("item stuck")},
                                   state=self.state, now=self.now)
        spec_grace = self.goals.goal_spec("queue-moving")["grace"]
        self.assertEqual([], self.goals.stalled(self.state, now=self.now + 10))
        offered = self.goals.stalled(self.state, now=self.now + spec_grace + 1)
        self.assertEqual(["queue-moving"], [row["goal"] for row in offered])
        episode = self.goals.load_episode(self.state, "queue-moving")
        episode["attempts"] = 1
        episode["next_attempt_at"] = self.goals._iso(self.now + spec_grace + 1200)
        self.goals.save_episode(self.state, "queue-moving", episode)
        self.assertEqual([], self.goals.stalled(self.state, now=self.now + spec_grace + 10))
        episode["attempts"] = 3
        episode["stuck_at"] = self.goals._iso(self.now)
        self.goals.save_episode(self.state, "queue-moving", episode)
        self.assertEqual([], self.goals.stalled(self.state, now=self.now + spec_grace + 7200))

    def test_reopen_clears_the_stuck_state_but_keeps_the_clock(self):
        """A session with new evidence resets attempts without rewriting the violation clock."""
        self.goals.update_episodes({"queue-moving": self.goals._bad("item stuck")},
                                   state=self.state, now=self.now)
        episode = self.goals.load_episode(self.state, "queue-moving")
        episode.update({"attempts": 3, "stuck_at": self.goals._iso(self.now)})
        self.goals.save_episode(self.state, "queue-moving", episode)
        self.goals.reopen(self.state, "queue-moving", "new evidence", now=self.now + 100)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual(0, episode["attempts"])
        self.assertIsNone(episode["stuck_at"])
        self.assertEqual(self.goals._iso(self.now), episode["first_violated_at"])


    def test_suppressed_preserves_the_violation_clock_and_attempts(self):
        """A suppression is an excuse, not a resolution: clock, attempts and next retry survive it."""
        self.goals.update_episodes({"queue-moving": self.goals._bad("item stuck")},
                                   state=self.state, now=self.now)
        episode = self.goals.load_episode(self.state, "queue-moving")
        episode["attempts"] = 2
        episode["next_attempt_at"] = self.goals._iso(self.now + 9000)
        self.goals.save_episode(self.state, "queue-moving", episode)
        self.goals.update_episodes({"queue-moving": self.goals._suppressed("dispatch holds it")},
                                   state=self.state, now=self.now + 600)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual("suppressed", episode["last_verdict"])
        self.assertEqual(self.goals._iso(self.now), episode["first_violated_at"])
        self.assertEqual(2, episode["attempts"])
        self.assertEqual(self.goals._iso(self.now + 9000), episode["next_attempt_at"])
        self.assertEqual(self.goals._iso(self.now + 600), episode["suppressed_since"])
        self.goals.update_episodes({"queue-moving": self.goals._suppressed("still held")},
                                   state=self.state, now=self.now + 1200)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual(self.goals._iso(self.now + 600), episode["suppressed_since"])

    def test_suppression_without_a_prior_violation_keeps_no_clock(self):
        """An excuse with no violation behind it starts no clock and sets only its own start."""
        self.goals.update_episodes({"queue-moving": self.goals._suppressed("dispatch holds it")},
                                   state=self.state, now=self.now)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertIsNone(episode["first_violated_at"])
        self.assertEqual("suppressed", episode["last_verdict"])
        self.assertEqual(self.goals._iso(self.now), episode["suppressed_since"])

    def test_satisfied_or_unknown_clears_the_suppression_record(self):
        """The suppression's start is its own field: any non-suppressed verdict takes it away."""
        self.goals.update_episodes({"queue-moving": self.goals._suppressed("dispatch holds it")},
                                   state=self.state, now=self.now)
        self.goals.update_episodes({"queue-moving": self.goals._unknown("cannot look")},
                                   state=self.state, now=self.now + 600)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertIsNone(episode["suppressed_since"])
        self.goals.update_episodes({"queue-moving": self.goals._suppressed("held again")},
                                   state=self.state, now=self.now + 1200)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual(self.goals._iso(self.now + 1200), episode["suppressed_since"])
        self.goals.update_episodes({"queue-moving": self.goals._ok("fine")},
                                   state=self.state, now=self.now + 1800)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertIsNone(episode["suppressed_since"])
        self.assertIsNone(episode["first_violated_at"])
        self.assertEqual(0, episode["attempts"])

    def test_continuous_suppression_past_the_ceiling_is_judged_again(self):
        """Six hours of continuous suppression is no longer an excuse: the episode is violated."""
        self.goals.update_episodes({"queue-moving": self.goals._bad("item stuck")},
                                   state=self.state, now=self.now - 30 * 3600)
        all_good = {name: self.goals._ok("fine") for name in self.goals.GOAL_NAMES}
        all_good["queue-moving"] = self.goals._suppressed("dispatch holds it")
        self.goals.update_episodes(all_good, state=self.state, now=self.now - 7 * 3600)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual("suppressed", episode["last_verdict"])
        self.assertEqual(self.goals._iso(self.now - 7 * 3600), episode["suppressed_since"])
        self.assertEqual(self.goals._iso(self.now - 30 * 3600), episode["first_violated_at"])
        self.goals.update_episodes(all_good, state=self.state, now=self.now)
        episode = self.goals.load_episode(self.state, "queue-moving")
        self.assertEqual("violated", episode["last_verdict"])
        self.assertEqual(self.goals._iso(self.now - 30 * 3600), episode["first_violated_at"])
        self.assertIn("unjudged for 7.0h", episode["evidence"])
        self.assertIn("dispatch holds it", episode["evidence"])
        history_path = os.path.join(self.state, "goals", "queue-moving.history.jsonl")
        with open(history_path) as handle:
            history = [json.loads(line) for line in handle]
        self.assertEqual("violated", history[-1]["verdict"])
        self.assertIn("unjudged", history[-1]["evidence"])
        checks_path = os.path.join(self.state, "goals", "checks.jsonl")
        with open(checks_path) as handle:
            checks = [json.loads(line) for line in handle]
        self.assertEqual("suppressed", checks[-2]["verdicts"]["queue-moving"])
        self.assertEqual("violated", checks[-1]["verdicts"]["queue-moving"])
        # The same 24h stretch with the final sample converted is not certified; unconverted it is.
        start = self.now - 24 * 3600
        with open(checks_path, "w") as handle:
            for i in range(0, 69):
                handle.write(json.dumps(
                    {"at": self.goals._iso(start + i * 900),
                     "verdicts": {n: "satisfied" for n in self.goals.GOAL_NAMES}}) + "\n")
            for i in range(0, 28):
                verdicts = {n: "satisfied" for n in self.goals.GOAL_NAMES}
                verdicts["queue-moving"] = "suppressed"
                handle.write(json.dumps(
                    {"at": self.goals._iso(self.now - 7 * 3600 + i * 900),
                     "verdicts": verdicts}) + "\n")
            final = {"at": self.goals._iso(self.now),
                     "verdicts": {n: "satisfied" for n in self.goals.GOAL_NAMES}}
            final["verdicts"]["queue-moving"] = "violated"
            handle.write(json.dumps(final) + "\n")
        ok, sentence = self.goals.certify(self.state, hours=24.0, now=self.now + 300)
        self.assertFalse(ok, sentence)
        with open(checks_path) as handle:
            rows = [json.loads(line) for line in handle]
        rows[-1]["verdicts"]["queue-moving"] = "suppressed"
        with open(checks_path, "w") as handle:
            for row in rows:
                handle.write(json.dumps(row) + "\n")
        ok, sentence = self.goals.certify(self.state, hours=24.0, now=self.now + 300)
        self.assertTrue(ok, sentence)


class Certify(GoalCase):
    """goals.py certify: continuous satisfied samples, gaps break, blind is not stuck either."""

    def write_samples(self, stamps_and_states):
        """Append aggregate check lines to checks.jsonl."""
        os.makedirs(os.path.join(self.state, "goals"), exist_ok=True)
        path = os.path.join(self.state, "goals", "checks.jsonl")
        with open(path, "w") as handle:
            for stamp, state in stamps_and_states:
                verdicts = {name: state for name in self.goals.GOAL_NAMES}
                handle.write(json.dumps({"at": self.goals._iso(stamp), "verdicts": verdicts}) + "\n")

    def test_a_continuous_good_day_certifies(self):
        """Samples every 15 minutes for 24 hours, all satisfied, certify."""
        start = self.now - 24 * 3600
        stamps = [(start + i * 900, "satisfied") for i in range(0, 97)]
        self.write_samples(stamps)
        ok, sentence = self.goals.certify(self.state, hours=24.0, now=self.now)
        self.assertTrue(ok, sentence)

    def test_a_gap_or_a_bad_sample_breaks_the_stretch(self):
        """A 21-minute gap or one violated sample refuses the certificate and reports the stretch."""
        start = self.now - 24 * 3600
        stamps = [(start + i * 900, "satisfied") for i in range(0, 40)]
        stamps += [(start + 40 * 900 + 1500 + i * 900, "satisfied") for i in range(0, 55)]
        self.write_samples(stamps)
        ok, sentence = self.goals.certify(self.state, hours=24.0, now=self.now)
        self.assertFalse(ok)
        self.assertIn("clean stretch", sentence)
        stamps = [(start + i * 900, "satisfied") for i in range(0, 97)]
        stamps[50] = (stamps[50][0], "violated")
        self.write_samples(stamps)
        ok, sentence = self.goals.certify(self.state, hours=24.0, now=self.now)
        self.assertFalse(ok)

    def test_a_stuck_episode_refuses_certification(self):
        """An open stuck episode is itself why the loop cannot certify."""
        start = self.now - 24 * 3600
        self.write_samples([(start + i * 900, "satisfied") for i in range(0, 97)])
        episode = {"goal": "queue-moving", "stuck_at": self.goals._iso(self.now),
                   "first_violated_at": self.goals._iso(start), "last_verdict": "violated"}
        self.goals.save_episode(self.state, "queue-moving", episode)
        ok, sentence = self.goals.certify(self.state, hours=24.0, now=self.now)
        self.assertFalse(ok)
        self.assertIn("stuck", sentence)


if __name__ == "__main__":
    unittest.main()
