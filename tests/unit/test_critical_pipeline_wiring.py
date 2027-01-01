"""Wiring tests: cve-daily produces and queues the assessment; candidate-intake merges it."""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
CVE_DAILY = REPO / "bin" / "cve-daily.sh"
CANDIDATE_INTAKE = REPO / "bin" / "candidate-intake.sh"

TRIAGE_STUB = '''#!/usr/bin/env python3
"""Stand in for cve-triage.py: write a raw snapshot and a queue."""
import json, os, sys
args = sys.argv[1:]
out = args[args.index("--out-dir") + 1]
os.makedirs(os.path.join(out, "raw"), exist_ok=True)
with open(os.path.join(out, "queue.json"), "w") as handle:
    json.dump({"queue": [{"id": "CVE-2099-0001", "product": "php", "kev": True, "epss": 0.5}]}, handle)
with open(os.path.join(out, "raw", "nvd.json"), "w") as handle:
    json.dump({"vulnerabilities": []}, handle)
with open(os.path.join(out, "raw", "kev.json"), "w") as handle:
    json.dump({"vulnerabilities": []}, handle)
'''

POC_STUB = '''#!/usr/bin/env python3
"""Stand in for poc-index.py."""
import json, sys
args = sys.argv[1:]
with open(args[args.index("--out") + 1], "w") as handle:
    json.dump({"cves": {}}, handle)
'''

ASSESS_STUB = '''#!/usr/bin/env python3
"""Stand in for critical-assess.py: write the assessment artifacts and log argv."""
import json, os, sys
args = sys.argv[1:]
with open(os.environ["STUB_ARGV_FILE"], "a") as handle:
    handle.write(json.dumps(sys.argv) + "\\n")
if int(os.environ.get("STUB_ASSESS_EXIT", "0")):
    sys.exit(int(os.environ["STUB_ASSESS_EXIT"]))
out = args[args.index("--out") + 1]
markdown = args[args.index("--markdown") + 1]
with open(out, "w") as handle:
    json.dump({"summary": {"critical": 2, "tarpit_triggers": 1,
                           "by_disposition": {"covered": 0, "candidate_http": 1,
                                              "research_needed": 1}},
               "assessments": [{"cve": "CVE-2099-0002", "disposition": "candidate_http",
                                "cvss": 9.8, "matched_products": ["foo/bar"]}]}, handle)
open(markdown, "w").write("# assessment\\n")
'''

QUEUE_STUB = '''#!/usr/bin/env python3
"""Stand in for critical-research-queue.py: log argv and write a queue file."""
import json, os, sys
args = sys.argv[1:]
with open(os.environ["STUB_ARGV_FILE"], "a") as handle:
    handle.write(json.dumps(sys.argv) + "\\n")
with open(args[args.index("--queue") + 1], "w") as handle:
    json.dump({"schema": 1, "entries": {}}, handle)
'''

FUNNEL_STUB = '''#!/usr/bin/env python3
"""Stand in for a funnel step: log argv and exit cleanly."""
import json, os, sys
with open(os.environ["STUB_ARGV_FILE"], "a") as handle:
    handle.write(json.dumps(sys.argv) + "\\n")
'''


def scratch():
    """Create a scratch directory under the repository's tmp/ disk."""
    return pathlib.Path(tempfile.mkdtemp(dir=str(REPO / "tmp")))


class DailyCriticalStage(unittest.TestCase):
    """The daily pass runs the assessment, writes the delta, and updates the research queue."""

    def setUp(self):
        """A scratch checkout with stub stages and an external state root."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.repo = self.tmp / "repo"
        (self.repo / "bin").mkdir(parents=True)
        for name, body in (("cve-triage.py", TRIAGE_STUB), ("poc-index.py", POC_STUB),
                           ("critical-assess.py", ASSESS_STUB),
                           ("critical-research-queue.py", QUEUE_STUB),
                           ("cve-dispatch.py", FUNNEL_STUB), ("cve-backlog.py", FUNNEL_STUB)):
            path = self.repo / "bin" / name
            path.write_text(body)
            path.chmod(0o755)
        venv = self.repo / ".venv" / "bin"
        venv.mkdir(parents=True)
        (venv / "python").symlink_to(sys.executable)
        self.argv_file = self.tmp / "argv.jsonl"

    def run_daily(self, assess_exit="0"):
        """Run the real cve-daily.sh against the scratch repo."""
        env = dict(os.environ)
        env.update({
            "FLEET_FILTER_REPO": str(self.repo),
            "TRIAGE_DIR": str(self.tmp / "triage"),
            "FLEET_FILTER_STATE": str(self.tmp / "state"),
            "FLEET_FILTER_QUEUE": str(self.tmp / "queue"),
            "FLEET_FILTER_RESEARCH_QUEUE": str(self.tmp / "research-queue.json"),
            "STUB_ARGV_FILE": str(self.argv_file),
            "STUB_ASSESS_EXIT": assess_exit,
        })
        done = subprocess.run(["bash", str(CVE_DAILY)], capture_output=True, text=True,
                              env=env, timeout=120)
        recorded = []
        if self.argv_file.exists():
            recorded = [json.loads(line) for line in self.argv_file.read_text().splitlines() if line]
        return done, recorded

    def test_assessment_artifacts_delta_and_research_queue_are_written(self):
        """A normal pass produces the assessment, its delta, and updates the research queue."""
        done, recorded = self.run_daily()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        runs = sorted((self.tmp / "triage").glob("*"))
        self.assertEqual(len(runs), 1)
        out = runs[0]
        self.assertTrue((out / "critical-assess.json").is_file())
        self.assertTrue((out / "critical-assess.md").is_file())
        self.assertTrue((out / "critical-delta.md").is_file())
        self.assertIn("No earlier assessment", (out / "critical-delta.md").read_text())
        self.assertTrue((self.tmp / "research-queue.json").is_file())
        messages = [argv for argv in recorded]
        assess = [a for a in messages if any(part.endswith("critical-assess.py") for part in a)]
        queue = [a for a in messages if any(part.endswith("critical-research-queue.py") for part in a)]
        self.assertEqual(len(assess), 1, messages)
        self.assertEqual(len(queue), 1, messages)
        self.assertIn("--assessment", queue[0])

    def test_assessment_failure_fails_run_without_blocking_dispatch(self):
        """The unit fails on a broken assessor, but dispatch/backlog still run."""
        done, recorded = self.run_daily(assess_exit="2")
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn("critical assessment failed", done.stderr)
        dispatch = [a for a in recorded if any(part.endswith("cve-dispatch.py") for part in a)]
        backlog = [a for a in recorded if any(part.endswith("cve-backlog.py") for part in a)]
        self.assertEqual(len(dispatch), 1)
        self.assertEqual(len(backlog), 1)


class CandidateIntakeCatalogMerge(unittest.TestCase):
    """candidate-intake merges a catalog candidate_http row into the review queue."""

    def setUp(self):
        """A scratch state root with one triage run and a prebuilt assessment."""
        self.tmp = scratch()
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        self.state = self.tmp / "state"
        run = self.state / "triage" / "2027-01-01T0000"
        (run / "raw").mkdir(parents=True)
        nvd = {"vulnerabilities": [{"cve": {
            "id": "CVE-2099-0101",
            "descriptions": [{"lang": "en", "value": "Catalog candidate web RCE."}],
        }}]}
        (run / "raw" / "nvd.json").write_text(json.dumps(nvd))
        assessment = {"summary": {"critical": 1}, "assessments": [{
            "cve": "CVE-2099-0101", "disposition": "candidate_http", "cvss": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "matched_products": ["example/product"], "products": ["example/product"],
        }]}
        (run / "critical-assess.json").write_text(json.dumps(assessment))

    def test_catalog_row_reaches_dry_run_candidate_list(self):
        """The merged candidates file carries catalog provenance and the selector sees one new row."""
        env = {"PATH": "/usr/bin:/bin:/usr/local/bin",
               "FLEET_FILTER_REPO": str(REPO), "FLEET_FILTER_STATE": str(self.state)}
        done = subprocess.run(["bash", str(CANDIDATE_INTAKE), "--dry-run"],
                              capture_output=True, text=True, env=env, timeout=120, cwd=str(REPO))
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("1 candidate(s), 1 new, 0 blocked", done.stdout)
        self.assertIn("would review 1 candidate(s)", done.stdout)
        merged = json.loads((self.state / "intake" / "merged.json").read_text())["queue"]
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["id"], "CVE-2099-0101")
        self.assertEqual(merged[0]["matched_via"], "catalog")
        self.assertEqual(merged[0]["via"], "catalog")


if __name__ == "__main__":
    unittest.main()
