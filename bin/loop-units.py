#!/usr/bin/env python3
"""The units the loop depends on, in one place.

The list was written three times - in the digest, in the watch, and in the installer - and the copies
disagreed: the digest scanned three of nine units, then all nine, while the watch scanned five. A
monitor that cannot see a unit is the failure mode both were written to prevent, so the lane units come
from `config/lanes.json` through bin/lane-registry.py, the units with no lane behind them are named
here once, and a test asserts the list matches systemd/ on disk.

Usage: imported by bin/digest.py and bin/ops-watch.py; `bin/loop-units.py` prints them.
"""

import importlib.util
import os
import sys

REPO = os.environ.get("FLEET_FILTER_REPO", os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The units that belong to a lane are the registry's, in registry order: one timer and one service per
# lane, so a lane added to the registry is monitored without a second edit here. These are the loop's
# own units, which no lane owns and which therefore stay named where the loop is.
INFRA_TIMERS = (
    ("fleet-filter-policy-publish.timer", "fleet-filter-policy-publish.service"),
    ("fleet-filter-ops-watch.timer", "fleet-filter-ops-watch.service"),
    ("fleet-filter-digest.timer", "fleet-filter-digest.service"),
    ("fleet-filter-github-audit.timer", "fleet-filter-github-audit.service"),
    ("fleet-filter-dispatch.timer", "fleet-filter-dispatch.service"),
    # The cve-worker lane's own dispatcher: it holds only its lane lease, so a four-hour session
    # cannot starve the maintenance lanes the checkout-lease dispatcher runs.
    ("fleet-filter-worker-dispatch.timer", "fleet-filter-worker-dispatch.service"),
    # The "is anything stuck" probe: one exit status over records, queue, lanes and pull requests,
    # logged every fifteen minutes so a clean day is a record and not a memory.
    ("fleet-filter-stuck-watch.timer", "fleet-filter-stuck-watch.service"),
    # Every other unit writes into tmp/; this one empties it. The dispatcher prunes its own state while it
    # holds the checkout lease, and bin/prune-build-host.py prunes the build host's images, but the
    # repository's scratch directory had no owner until friction-131.
    ("fleet-filter-scratch-prune.timer", "fleet-filter-scratch-prune.service"),
)


def registry():
    """bin/lane-registry.py, loaded by path from the repository the units are read from."""
    path = os.path.join(REPO, "bin", "lane-registry.py")
    if not os.path.exists(path):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lane-registry.py")
    spec = importlib.util.spec_from_file_location("lane_registry_for_loop_units", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Timer -> the service it starts. The service name is what the journal is queried for; the timer is
# what systemctl reports as active, and a timer stays "active" while its service fails every hour,
# which is why both are needed.
TIMERS = tuple(registry().unit_pairs()) + INFRA_TIMERS


# Units that ship in this repository but run on the fleet's hosts, not on the control node that drives
# the loop. Naming them here is what lets a test compare the whole directory against the two lists and
# fail on a timer that belongs to neither - which is how a new stage ends up monitored by nothing.
# "Host unit" means the repository defines it for a deployment host, not that this workstation runs it:
# build-prune, gateway-rebuild, ui-sync and webtree-audit are deployed on build01 and lab-web01, name
# that host's account and interpreter, and have never been installed here. `fleet-filter-dispatch` is
# this host's only scheduler, and `units()` below is the set ops-watch counts.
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
