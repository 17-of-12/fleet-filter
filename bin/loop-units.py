#!/usr/bin/env python3
"""The units the loop depends on, in one place.

The list was written three times - in the digest, in the watch, and in the installer - and the copies
disagreed: the digest scanned three of nine units, then all nine, while the watch scanned five. A
monitor that cannot see a unit is the failure mode both were written to prevent, so the list is a
module and a test asserts it matches systemd/ on disk.

Usage: imported by bin/digest.py and bin/ops-watch.py; `bin/loop-units.py` prints them.
"""

import os
import sys

REPO = os.environ.get("FLEET_FILTER_REPO", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Timer -> the service it starts. The service name is what the journal is queried for; the timer is
# what systemctl reports as active, and a timer stays "active" while its service fails every hour,
# which is why both are needed.
TIMERS = (
    ("fleet-filter-cve-triage.timer", "fleet-filter-cve-triage.service"),
    ("fleet-filter-candidate-intake.timer", "fleet-filter-candidate-intake.service"),
    ("fleet-filter-cve-worker.timer", "fleet-filter-cve-worker.service"),
    ("fleet-filter-pr-review.timer", "fleet-filter-pr-review.service"),
    ("fleet-filter-policy-publish.timer", "fleet-filter-policy-publish.service"),
    ("fleet-filter-publish-drift.timer", "fleet-filter-publish-drift.service"),
    ("fleet-filter-ops-watch.timer", "fleet-filter-ops-watch.service"),
    ("fleet-filter-digest.timer", "fleet-filter-digest.service"),
    ("fleet-filter-github-audit.timer", "fleet-filter-github-audit.service"),
    # The loop's own defects: accepted friction items become work, and a session fixes them.
    ("fleet-filter-friction.timer", "fleet-filter-friction.service"),
    ("fleet-filter-dispatch.timer", "fleet-filter-dispatch.service"),
)


# Units that ship in this repository but run on the fleet's hosts, not on the control node that drives
# the loop. Naming them here is what lets a test compare the whole directory against the two lists and
# fail on a timer that belongs to neither - which is how a new stage ends up monitored by nothing.
HOST_UNITS = (
    "fleet-filter-build-prune.timer",
    "fleet-filter-gateway-cert.timer",
    "fleet-filter-gateway-rebuild.timer",
    "fleet-filter-policy-fetch.timer",
    "fleet-filter-ui-sync.timer",
    "fleet-filter-webtree-audit.timer",
)


def units():
    """Timer names, for callers that only need those."""
    return tuple(timer for timer, _ in TIMERS)


def shipped():
    """Timer units that exist in systemd/ on disk, for the parity test."""
    directory = os.path.join(REPO, "systemd")
    if not os.path.isdir(directory):
        return ()
    return tuple(sorted(name for name in os.listdir(directory)
                        if name.startswith("fleet-filter-") and name.endswith(".timer")))


if __name__ == "__main__":
    print("\n".join("%s\t%s" % pair for pair in TIMERS))
    sys.exit(0)
