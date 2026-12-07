"""G4: the daily pass dispatches into its queue, fails when the funnel fails, keeps the tree clean.

PURPOSE
-------
`bin/cve-daily.sh` passed `${WORKQUEUE:+--queue-dir "$WORKQUEUE"}` to both funnel steps and never
assigned the variable, so the expansion was always empty: the helpers fell back to their own hardcoded
`/var/lib/fleet-filter/workqueue` and a run with FLEET_FILTER_QUEUE set dispatched into the production
queue (or, on a tree without that path, wrote nothing). The same lines then ended in `|| echo ...`, so a
dispatch that created no work item left the unit exiting 0 - a silently empty queue, which the script's
own header calls out as the failure it exists to prevent.

The pass is run for real here, against a scratch checkout whose three stages are stubs, so what is
asserted is the script's own wiring: the arguments the funnel receives and the exit status.

The second half of the file is the other thing the script can get wrong with the same cost: writing
inside the checkout. Friction-43 was the deferred ledger defaulting to `data/intake/deferred.jsonl`,
left uncommitted, so the shared tree sat dirty and the lanes that publish, release, or repair the loop
refused to start. `bin/cve-daily.sh` now refuses a write target inside the checkout; these tests drive
that refusal and check that the ledger it validates is the one it hands to both funnel steps.
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "bin" / "cve-daily.sh"

TRIAGE_STUB = '''#!/usr/bin/env python3
"""Stand in for bin/cve-triage.py: write one queued CVE into the run directory it was given."""

import json
import os
import sys

args = sys.argv[1:]
out = args[args.index("--out-dir") + 1]
os.makedirs(out, exist_ok=True)
with open(os.path.join(out, "queue.json"), "w") as handle:
    json.dump({"queue": [{"id": "CVE-2026-0001", "product": "php", "kev": True, "epss": 0.5}]}, handle)
'''

POC_STUB = '''#!/usr/bin/env python3
"""Stand in for bin/poc-index.py: write an empty proof-of-concept index."""

import json
import os
import sys

args = sys.argv[1:]
out = args[args.index("--out") + 1]
with open(out, "w") as handle:
    json.dump({"cves": {}}, handle)
'''

FUNNEL_STUB = '''#!/usr/bin/env python3
"""Stand in for a funnel step: record the arguments it received, then exit with the stub's status."""

import json
import os
import sys

with open(os.environ["STUB_ARGV_FILE"], "a") as handle:
    handle.write(json.dumps(sys.argv) + "\\n")
sys.exit(int(os.environ.get("STUB_FUNNEL_EXIT", "0")))
'''


class DailyPass(unittest.TestCase):
    """One run of the pass, with the three stages it shells out to replaced by stubs."""

    def setUp(self):
        """A scratch checkout: the lane scripts it calls, and a run directory outside it."""
        self.tmp = pathlib.Path(tempfile.mkdtemp(dir=str(ROOT / "tmp")))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.repo = self.tmp / "repo"
        (self.repo / "bin").mkdir(parents=True)
        for name, body in (("cve-triage.py", TRIAGE_STUB), ("poc-index.py", POC_STUB),
                           ("cve-dispatch.py", FUNNEL_STUB), ("cve-backlog.py", FUNNEL_STUB)):
            path = self.repo / "bin" / name
            path.write_text(body)
            path.chmod(0o755)
        venv = self.repo / ".venv" / "bin"
        venv.mkdir(parents=True)
        (venv / "python").symlink_to(sys.executable)
        self.argv_file = self.tmp / "argv.jsonl"

    def run_pass(self, queue=None, funnel_exit="0", **overrides):
        """Run the real script against the scratch checkout and return (status, recorded argv, output).

        `overrides` are extra environment variables, applied last, so a test can point one of the
        pass's output locations at a place of the test's choosing (friction-43 does exactly that).
        """
        environment = dict(os.environ)
        environment.update({
            "FLEET_FILTER_REPO": str(self.repo),
            "TRIAGE_DIR": str(self.tmp / "triage"),
            "STUB_ARGV_FILE": str(self.argv_file),
            "STUB_FUNNEL_EXIT": funnel_exit,
        })
        environment.pop("WORKQUEUE", None)
        if queue is None:
            environment.pop("FLEET_FILTER_QUEUE", None)
        else:
            environment["FLEET_FILTER_QUEUE"] = queue
        for key, value in overrides.items():
            environment[key] = str(value)
        done = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True,
                              env=environment, timeout=120)
        recorded = []
        if self.argv_file.exists():
            import json
            recorded = [json.loads(line) for line in self.argv_file.read_text().splitlines() if line]
        return done, recorded

    def checkout_snapshot(self):
        """Every path in the scratch checkout with its size and mtime - the shape of the tree."""
        snapshot = {}
        for base, dirs, files in os.walk(str(self.repo)):
            for name in list(dirs) + files:
                path = os.path.join(base, name)
                info = os.lstat(path)  # lstat, so a symlink is measured as the link, not its target
                snapshot[os.path.relpath(path, str(self.repo))] = (info.st_size, info.st_mtime_ns)
        return snapshot

    def queue_arguments(self, recorded):
        """The --queue-dir value each funnel step was given, in call order."""
        values = []
        for argv in recorded:
            self.assertIn("--queue-dir", argv, "a funnel step was called with no queue directory")
            values.append(argv[argv.index("--queue-dir") + 1])
        return values

    def test_every_funnel_step_is_given_the_configured_queue(self):
        """FLEET_FILTER_QUEUE is the queue the loop reads; a hardcoded default is another queue."""
        queue = str(self.tmp / "custom-queue")
        done, recorded = self.run_pass(queue=queue)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.queue_arguments(recorded), [queue, queue])

    def test_the_default_queue_is_the_one_the_loop_documents(self):
        """With nothing configured, the pass still names the queue a deployment uses."""
        done, recorded = self.run_pass()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.queue_arguments(recorded),
                         ["/var/lib/fleet-filter/workqueue"] * 2)

    def test_a_failed_dispatch_fails_the_run(self):
        """`|| echo` turned "no work item was written" into exit 0 and a log line nobody reads."""
        queue = str(self.tmp / "custom-queue")
        done, recorded = self.run_pass(queue=queue, funnel_exit="1")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("dispatch failed", done.stderr)
        self.assertIn("cve-daily: wrote", done.stdout,
                      "the queue and the report were still written and the run should say so")
        self.assertEqual(self.queue_arguments(recorded), [queue, queue])

    def test_a_ledger_inside_the_checkout_fails_the_pass(self):
        """Friction-43, reproduced: `data/intake/deferred.jsonl` inside the tree.

        `bin/cve-dispatch.py` used to default --deferred-ledger to a tracked path in the repository,
        the pass called it without overriding that, and every four-hourly run left an uncommitted edit
        in the shared checkout - which is what bin/friction-worker.sh refuses to start on. The fix
        (e24cead) moved the ledger under $FLEET_FILTER_STATE; this is the check the pass now makes
        before it writes anything, so the old configuration fails the unit instead of poisoning the
        tree for every lane behind it.
        """
        ledger = self.repo / "data" / "intake" / "deferred.jsonl"
        done, recorded = self.run_pass(queue=str(self.tmp / "queue"), FLEET_FILTER_DEFERRED=ledger)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("deferred ledger", done.stderr)
        self.assertIn("inside the checkout", done.stderr)
        self.assertFalse(ledger.exists(), "a pass that refuses must not write the file either")
        self.assertEqual(recorded, [], "the pass must refuse before it runs the funnel, not after")

    def test_a_run_directory_inside_the_checkout_fails_the_pass(self):
        """Same rule, same reason, for the other two directories the pass writes into."""
        for variable, value in (("TRIAGE_DIR", self.repo / "triage"),
                                ("FLEET_FILTER_QUEUE", self.repo / "workqueue")):
            with self.subTest(variable=variable):
                done, recorded = self.run_pass(**{variable: value})
                self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
                self.assertIn("inside the checkout", done.stderr)
                self.assertEqual(recorded, [], "the pass must refuse before it runs the funnel")

    def test_the_ledger_it_checks_is_the_ledger_it_passes_on(self):
        """A guard that measures a different path than the one used is no guard: assert they match.

        The check would be vacuous if the pass validated one path and then let each funnel step
        re-derive its own, so the resolved value is asserted on the argv of both funnel calls.
        """
        queue = str(self.tmp / "queue")
        ledger = str(self.tmp / "state" / "intake" / "deferred.jsonl")
        done, recorded = self.run_pass(queue=queue, FLEET_FILTER_DEFERRED=ledger)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(len(recorded), 2, "both funnel steps should have run")
        for argv in recorded:
            script, rest = argv[0], argv[1:]  # the stub's shebang makes the script argv[0], not python
            flag = "--deferred-ledger" if script.endswith("cve-dispatch.py") else "--ledger"
            self.assertIn(flag, rest, "{} was called without naming the ledger".format(script))
            self.assertEqual(rest[rest.index(flag) + 1], ledger)

    def test_a_normal_run_leaves_the_checkout_it_runs_in_untouched(self):
        """The invariant behind friction-43, from the script's side: a good run touches no file in it."""
        before = self.checkout_snapshot()
        done, _ = self.run_pass(queue=str(self.tmp / "queue"))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.checkout_snapshot(), before,
                         "the pass created, removed, or modified a file inside the checkout")


if __name__ == "__main__":
    unittest.main()
