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
        self.goals._HELPERS.update({
            "ops-watch": self.ow,
            "journal": self.journal,
            "leases": self.leases,
            "loop-units": FakeLoopUnits(),
            "lane-registry": FakeRegistry(),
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
        """A zero commit count satisfies the goal, being ahead violates it, a failed fetch is
        unknown, and a live lease suppresses the check."""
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
        self.hold_lease("checkout", reason="held by dispatch")
        self.assertEqual("suppressed", self.run_check("private-pushed").state)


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
