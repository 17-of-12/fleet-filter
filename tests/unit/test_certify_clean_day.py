"""The 24-hour certification: a clean stretch of probe samples that the loop's own journal backs."""

import calendar
import contextlib
import io
import importlib.util
import json
import os
import pathlib
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
SPEC = importlib.util.spec_from_file_location("certify", ROOT / "bin" / "certify-clean-day.py")
CERTIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CERTIFY)

LANES = ("publish-drift", "candidate-intake", "cve-triage", "friction", "reconcile")


def iso(epoch):
    """A GitHub/journal style UTC stamp."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


class Certify(unittest.TestCase):
    """Synthetic probe logs and journals; the bar is 24 h of clean samples with no gap."""

    START = calendar.timegm(time.strptime("2026-12-22T00:00:00", "%Y-%m-%dT%H:%M:%S"))

    def _run(self, samples, journal_rows, hours=24.0):
        """Run main() over a scratch log and journal; return (code, printed output)."""
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "stuck-watch.log")
            state = os.path.join(tmp, "state")
            os.makedirs(state)
            with open(log, "w") as handle:
                for stamp, findings in samples:
                    handle.write("== %s\n" % iso(stamp))
                    if findings:
                        for finding in findings:
                            handle.write("STUCK: %s\n" % finding)
                    else:
                        handle.write("NOTHING STUCK (open pulls 0, pass live False, worker session False)\n")
            with open(os.path.join(state, "journal.jsonl"), "w") as handle:
                for row in journal_rows:
                    handle.write(json.dumps({"rec": row}) + "\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = CERTIFY.main(["--log", log, "--state", state, "--hours", str(hours)])
        return code, out.getvalue()

    def _run_raw(self, log_text, journal_rows, hours=24.0):
        """Run main() over a hand-written probe log and a journal."""
        with tempfile.TemporaryDirectory() as tmp:
            log = os.path.join(tmp, "stuck-watch.log")
            state = os.path.join(tmp, "state")
            os.makedirs(state)
            with open(log, "w") as handle:
                handle.write(log_text)
            with open(os.path.join(state, "journal.jsonl"), "w") as handle:
                for row in journal_rows:
                    handle.write(json.dumps({"rec": row}) + "\n")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = CERTIFY.main(["--log", log, "--state", state, "--hours", str(hours)])
        return code, out.getvalue()

    def _samples(self, count=97, every=15 * 60, stuck_at=None):
        """A clean run of probe samples, optionally with one stuck sample at an index."""
        out = []
        for index in range(count):
            stamp = self.START + index * every
            out.append((stamp, ["something stuck"] if index == stuck_at else []))
        return out

    def _journal(self, lanes=LANES, worker=True):
        """A dispatch journal whose lanes all completed successfully inside the stretch."""
        rows = [{"at": iso(self.START + 600), "finished_at": iso(self.START + 700),
                 "lane": lane, "outcome": "ran"} for lane in lanes]
        if worker:
            rows.append({"at": iso(self.START + 3600), "finished_at": iso(self.START + 3601),
                         "lane": "cve-worker", "outcome": "ran"})
        return rows

    def test_a_clean_day_certifies(self):
        """96+ clean samples over 24 h, every cadence lane ran and a worker session closed `ran`."""
        code, printed = self._run(self._samples(), self._journal())
        self.assertEqual(code, 0, printed)
        self.assertIn("CERTIFIED", printed)

    def test_one_stuck_sample_breaks_the_stretch(self):
        """A day is clean only if every sample in it is; one finding resets the clock."""
        code, printed = self._run(self._samples(stuck_at=50), self._journal())
        self.assertEqual(code, 1, printed)
        self.assertIn("NOT CERTIFIED", printed)

    def test_a_gap_in_the_samples_is_not_a_clean_day(self):
        """A missing two hours of probe coverage is not two clean hours."""
        samples = self._samples(count=49)
        tail = [(stamp + 120 * 60, findings) for stamp, findings in self._samples(count=49)]
        code, printed = self._run(samples + tail, self._journal())
        self.assertEqual(code, 1, printed)

    def test_a_later_stretch_that_satisfies_every_rule_is_certified(self):
        """A longer clean stretch with no worker row must not mask a qualifying one after it."""
        first = [(self.START + index * 900, []) for index in range(97)]
        stuck = [(self.START + 97 * 900, ["something stuck"])]
        second_start = self.START + 98 * 900
        second = [(second_start + index * 900, []) for index in range(97)]
        journal = [{"at": iso(second_start + 100), "finished_at": iso(second_start + 200),
                    "lane": lane, "outcome": "ran"} for lane in LANES]
        journal.append({"at": iso(second_start + 300), "finished_at": iso(second_start + 400),
                        "lane": "cve-worker", "outcome": "ran"})
        code, printed = self._run(first + stuck + second, journal)
        self.assertEqual(code, 0, printed)
        self.assertIn("CERTIFIED", printed)

    def test_a_torn_probe_block_is_not_a_clean_sample(self):
        """A header with no verdict line is a torn write, not a clean hour."""
        lines = []
        for index in range(97):
            lines.append("== %s" % iso(self.START + index * 900))
            if index == 40:
                lines.append("")  # torn: no NOTHING STUCK line
            else:
                lines.append("NOTHING STUCK (open pulls 0, pass live False, worker session False)")
        code, printed = self._run_raw("\n".join(lines) + "\n", self._journal())
        self.assertEqual(code, 1, printed)

    def test_a_could_not_look_block_breaks_the_stretch(self):
        """The probe writes COULD NOT LOOK on exit 2; that gap is not a clean sample."""
        lines = []
        for index in range(97):
            lines.append("== %s" % iso(self.START + index * 900))
            lines.append("COULD NOT LOOK: cannot mint a token" if index == 12
                         else "NOTHING STUCK (open pulls 0, pass live False, worker session False)")
        code, printed = self._run_raw("\n".join(lines) + "\n", self._journal())
        self.assertEqual(code, 1, printed)

    def test_a_cadence_lane_that_never_ran_fails_the_certificate(self):
        """The probe can be quiet while a lane has stopped running; the journal is the second witness."""
        journal = self._journal(lanes=tuple(lane for lane in LANES if lane != "friction"))
        code, printed = self._run(self._samples(), journal)
        self.assertEqual(code, 1, printed)
        self.assertIn("friction", printed)


if __name__ == "__main__":
    unittest.main()
