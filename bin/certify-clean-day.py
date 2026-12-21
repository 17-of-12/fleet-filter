#!/usr/bin/env python3
"""Certify a stretch in which the stuck probe found nothing and the loop kept moving.

The standing deliverable was "a full day without anything getting stuck" - and a day nobody measured is
a memory, not a record. `bin/pipeline-health.py` writes one block per run to
`/var/lib/fleet-filter/stuck-watch.log`; this reads that archive and answers whether it contains a
continuous >= 24 h stretch of clean samples with no gap, while every scheduled lane ran successfully
inside it and at least one worker session closed `ran`.

Exit: 0 certified, 1 not certified (each reason printed), 2 could not read the evidence.

The bar, so it is not argued later:
  * at least `--hours` (24) of coverage, samples no more than 20 minutes apart (the timer is 15);
  * every sample in the stretch says NOTHING STUCK (any STUCK line breaks the stretch);
  * every lane in the registry with a cadence ran with `outcome == ran` inside the stretch;
  * at least one cve-worker row closed `ran` inside the stretch (the queue moved, not just the probe).
"""

import argparse
import calendar
import json
import os
import sys
import time
import importlib.util

DEFAULT_LOG = "/var/lib/fleet-filter/stuck-watch.log"
DEFAULT_STATE = "/var/lib/fleet-filter"
MAX_GAP_SECONDS = 20 * 60
BIN = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.environ.get("FLEET_FILTER_REPO") or os.path.dirname(BIN)


def parse_stamp(text):
    """A UTC stamp as epoch seconds, or None."""
    try:
        return calendar.timegm(time.strptime((text or "")[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, TypeError):
        return None


def read_samples(path):
    """Every probe block in the log as (epoch, [findings]); unreadable -> None."""
    try:
        with open(path) as handle:
            lines = handle.read().splitlines()
    except OSError:
        return None
    samples = []
    current = None

    def close(block):
        """Finish one probe block; a block with neither verdict nor finding is a torn write."""
        if block is None:
            return
        stamp, findings, clean = block
        if stamp is None:
            return
        if not findings and not clean:
            findings = ["probe block had no verdict (torn write)"]
        samples.append((stamp, findings))

    for line in lines:
        if line.startswith("== "):
            close(current)
            current = (parse_stamp(line[3:].strip()), [], False)
            continue
        if current is None:
            continue
        stamp, findings, clean = current
        if line.startswith("STUCK:"):
            findings.append(line[6:].strip())
        elif line.startswith("NOTHING STUCK"):
            clean = True
        elif line.startswith("COULD NOT LOOK") or line.strip():
            findings.append(line.strip())
        current = (stamp, findings, clean)
    close(current)
    return samples


def clean_stretches(samples, max_gap=MAX_GAP_SECONDS):
    """Every maximal run of consecutive clean samples with no gap, as [(start, end)]."""
    stretches = []
    start = prev = None
    for stamp, findings in samples:
        if findings:
            if start is not None:
                stretches.append((start, prev))
            start = prev = None
            continue
        if start is not None and stamp - prev > max_gap:
            stretches.append((start, prev))
            start = None
        if start is None:
            start = stamp
        prev = stamp
    if start is not None:
        stretches.append((start, prev))
    return stretches


def longest_clean_stretch(samples, max_gap=MAX_GAP_SECONDS):
    """The longest run of consecutive clean samples with no gap; (start, end) or None."""
    stretches = clean_stretches(samples, max_gap)
    if not stretches:
        return None
    return max(stretches, key=lambda pair: pair[1] - pair[0])


def scheduled_lanes(repo=None):
    """Cadence lanes from the registry: {lane: cadence_seconds}."""
    spec = importlib.util.spec_from_file_location(
        "lane_registry_cert", os.path.join(repo or REPO_ROOT, "bin", "lane-registry.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.scheduled()


def journal_rows(path):
    """Every closing dispatch row; unreadable -> None."""
    rows = []
    try:
        with open(path) as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    record = json.loads(line).get("rec") or {}
                except ValueError:
                    continue
                if record.get("outcome") not in (None, "started"):
                    rows.append(record)
    except OSError:
        return None
    return rows


def lane_complaints(rows, start, end, lanes=None):
    """Lanes that did not run successfully inside the stretch, and a missing worker session."""
    complaints = []
    ran = {}
    for row in rows:
        at = parse_stamp((row.get("finished_at") or row.get("at") or ""))
        if at is None or at < start or at > end:
            continue
        if row.get("outcome") == "ran":
            ran[row.get("lane") or ""] = ran.get(row.get("lane") or "", 0) + 1
    for lane in sorted(lanes if lanes is not None else scheduled_lanes()):
        if not ran.get(lane):
            complaints.append("cadence lane %s did not complete successfully in the stretch" % lane)
    if not ran.get("cve-worker"):
        complaints.append("no cve-worker session closed `ran` in the stretch")
    return complaints


def main(argv=None):
    """Read the probe archive and print PASS/FAIL with the reasons."""
    parser = argparse.ArgumentParser(description="Certify a 24h clean stretch of the stuck probe")
    parser.add_argument("--log", default=os.environ.get("FLEET_FILTER_STUCK_LOG") or DEFAULT_LOG)
    parser.add_argument("--state", default=os.environ.get("FLEET_FILTER_STATE") or DEFAULT_STATE)
    parser.add_argument("--hours", type=float, default=24.0)
    parser.add_argument("--repo", default=REPO_ROOT)
    args = parser.parse_args(argv)

    samples = read_samples(args.log)
    if samples is None:
        print("certify: cannot read the probe log at %s" % args.log, file=sys.stderr)
        return 2
    rows = journal_rows(os.path.join(args.state, "journal.jsonl"))
    if rows is None:
        print("certify: cannot read the dispatch journal under %s" % args.state, file=sys.stderr)
        return 2
    try:
        lanes = scheduled_lanes(args.repo)
    except Exception as problem:
        print("certify: cannot read the lane registry under %s: %s" % (args.repo, problem),
              file=sys.stderr)
        return 2
    need = args.hours * 3600
    # Every qualifying stretch is judged, longest first: checking only the longest let a 26 h stretch
    # with no worker run mask a 24.5 h one that satisfied every rule.
    qualifying = sorted((pair for pair in clean_stretches(samples) if pair[1] - pair[0] >= need),
                        key=lambda pair: pair[1] - pair[0], reverse=True)
    if not qualifying:
        stretch = longest_clean_stretch(samples)
        have = 0 if stretch is None else stretch[1] - stretch[0]
        print("certify: NOT CERTIFIED - longest clean stretch is %.1f h, need %.1f h "
              "(samples %d, last %s)"
              % (have / 3600, args.hours, len(samples),
                 time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(samples[-1][0])) if samples else "none"))
        stuck = [s for s in samples if s[1]]
        if stuck:
            when = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stuck[-1][0]))
            print("certify: last stuck sample %s: %s" % (when, stuck[-1][1][0][:120]))
        return 1
    first_complaints = None
    for stretch in qualifying:
        complaints = lane_complaints(rows, stretch[0], stretch[1], lanes)
        if not complaints:
            print("certify: CERTIFIED - clean from %s to %s (%.1f h, %d samples)"
                  % (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stretch[0])),
                     time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stretch[1])),
                     (stretch[1] - stretch[0]) / 3600, len(samples)))
            return 0
        if first_complaints is None:
            first_complaints = complaints
    for complaint in first_complaints:
        print("certify: NOT CERTIFIED - " + complaint)
    return 1


if __name__ == "__main__":
    sys.exit(main())
