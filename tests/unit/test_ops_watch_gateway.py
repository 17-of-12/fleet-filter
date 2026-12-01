#!/usr/bin/env python3
"""Tests for the gateway binary check in bin/ops-watch.py.

The check used to compare the installed binary's mtime with the signature store's last commit -
a proxy that passed a binary rebuilt today from a stale checkout and failed a store edit that
changed no compiled source. It now compares the content fingerprint of the current gateway
source (what bin/gateway-source-fingerprint.py prints) with the fingerprint the newest artifact
record under data/artifacts/ recorded for the installed build. The comparison itself is pure,
so these tests exercise it - and the record lookup - without a binary, a gateway tree, or the
fingerprint tool.

Runs under Python 3.9 and 3.12; needs no third-party modules.
"""

from __future__ import print_function

import hashlib
import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

SPEC = importlib.util.spec_from_file_location("ops_watch", os.path.join(ROOT, "bin", "ops-watch.py"))
ops_watch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ops_watch)

PASS = 0
FAIL = 0

# Two distinct 64-character fingerprints, shaped like the sha256 hex the tool prints.
SOURCE_NOW = "aa" * 32
RECORDED = "bb" * 32
# A fake installed binary and the hash its artifact record claims for it.
BINARY_BYTES = b"the fake gateway binary the tests hash\n"
BINARY_SHA = hashlib.sha256(BINARY_BYTES).hexdigest()


def check(condition, label):
    """Record one assertion as a pass or a failure."""
    global PASS, FAIL
    if condition:
        PASS += 1
        print("ok   %s" % label)
    else:
        FAIL += 1
        print("FAIL %s" % label)


def test_comparison():
    """gateway_findings: equal, differing, no record, and a fingerprint tool failure."""
    check(ops_watch.gateway_findings(SOURCE_NOW, SOURCE_NOW) == [],
          "equal fingerprints produce no findings")

    differing = ops_watch.gateway_findings(SOURCE_NOW, RECORDED)
    check(len(differing) == 1, "differing fingerprints produce exactly one finding")
    check(RECORDED[:8] in differing[0] and SOURCE_NOW[:8] in differing[0],
          "the finding names both short hashes (installed %s, source %s)"
          % (RECORDED[:8], SOURCE_NOW[:8]))

    check(ops_watch.gateway_findings(SOURCE_NOW, None) == [ops_watch.GATEWAY_UNVERIFIED],
          "a missing artifact record is the unverified marker, not a pass")
    check(ops_watch.GATEWAY_UNVERIFIED == "no artifact record to compare",
          "the unverified message is the literal the report prints")

    failed = ops_watch.gateway_findings(None, RECORDED)
    check(len(failed) == 1 and "fingerprint" in failed[0] and "could not be computed" in failed[0],
          "a fingerprint tool failure is a finding that says the fingerprint failed")
    with_reason = ops_watch.gateway_findings(None, RECORDED, "boom: tree incomplete")
    check("boom: tree incomplete" in with_reason[0],
          "the tool failure finding carries the tool's own reason")
    check(ops_watch.gateway_findings(None, None, "boom: tree incomplete") == with_reason,
          "a tool failure is reported even when there is no record to compare against")


def write_record(directory, name, record):
    """Write one JSON file into a build directory and return its path."""
    path = os.path.join(directory, name)
    with open(path, "w") as handle:
        json.dump(record, handle)
    return path


def stamp(path, mtime):
    """Set a file or directory mtime explicitly, so "newest" is controlled by the test."""
    os.utime(path, (mtime, mtime))


def test_recorded_fingerprint():
    """_recorded_gateway_fingerprint: the newest directory holding a fingerprint record wins."""
    work = tempfile.mkdtemp(prefix="ops-watch-gateway-test.")
    try:
        check(ops_watch._recorded_gateway_fingerprint(os.path.join(work, "absent")) is None,
              "a missing artifacts directory yields no recorded fingerprint")
        check(ops_watch._recorded_gateway_fingerprint(work) is None,
              "an artifacts directory with no build directories yields no recorded fingerprint")

        old = os.path.join(work, "fleet-filter-gateway-0.1.0-aaaaaaa")
        new = os.path.join(work, "fleet-filter-gateway-0.1.0-bbbbbbb")
        os.makedirs(old)
        os.makedirs(new)
        old_fp = "old" * 21 + "o"
        new_fp = "new" * 21 + "n"
        write_record(old, "record.json", {"fingerprint": old_fp, "sha256": "x"})
        write_record(new, "record.json", {"fingerprint": new_fp, "sha256": "y"})
        for d, mtime in ((old, 1000000.0), (new, 2000000.0)):
            for f in os.listdir(d):
                stamp(os.path.join(d, f), mtime)
            stamp(d, mtime)
        check(ops_watch._recorded_gateway_fingerprint(work) == new_fp,
              "the newest build directory's fingerprint is the one returned")

        for d, mtime in ((old, 2000000.0), (new, 1000000.0)):
            stamp(d, mtime)
        check(ops_watch._recorded_gateway_fingerprint(work) == old_fp,
              "a later-named directory is not trusted over a newer mtime")

        other = os.path.join(work, "console-2026-11-15")
        os.makedirs(other)
        write_record(other, "manifest.json", {"captures": []})
        check(ops_watch._recorded_gateway_fingerprint(work) == old_fp,
              "a directory whose JSON lacks a fingerprint field is not an artifact record")

        broken = os.path.join(work, "fleet-filter-gateway-0.1.0-ccccccc")
        os.makedirs(broken)
        with open(os.path.join(broken, "record.json"), "w") as handle:
            handle.write("{not json")
        check(ops_watch._recorded_gateway_fingerprint(work) == old_fp,
              "an unreadable artifact JSON is skipped, not fatal")

        latest = os.path.join(work, "fleet-filter-gateway-0.1.0-ddddddd")
        os.makedirs(latest)
        latest_fp = "top" * 21 + "t"
        write_record(latest, "record.json", {"fingerprint": latest_fp})
        stamp(latest, 3000000.0)
        check(ops_watch._recorded_gateway_fingerprint(work) == latest_fp,
              "a genuinely newest record is picked up when it appears")

        multi = os.path.join(work, "fleet-filter-gateway-0.1.0-eeeeeee")
        os.makedirs(multi)
        first = write_record(multi, "aa.json", {"fingerprint": "one" * 25})
        second = write_record(multi, "bb.json", {"fingerprint": "two" * 25})
        stamp(first, 1000000.0)
        stamp(second, 2000000.0)
        stamp(multi, 2000000.0)
        check(ops_watch._artifact_record_fingerprint(multi) == "two" * 25,
              "within one directory the newest JSON with a fingerprint field wins")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_flat_record_shape():
    """The flat data/artifacts/<name>.json record, the shape the build scripts write, is read.

    Every fixture used to live inside a per-build subdirectory, so the branch that reads the flat
    records - the shape bin/build-gateway.sh and bin/record-gateway-install.sh actually write - was
    never executed here: deleting it left this suite green while the shipped shape went unread.
    """
    work = tempfile.mkdtemp(prefix="ops-watch-flat.")
    try:
        check(ops_watch._recorded_gateway_fingerprint(work) is None,
              "an empty artifacts directory holds no fingerprint")
        flat = os.path.join(work, "fleet-filter-gateway-native-aaaaaaaaaaaa-20261130T000000Z.json")
        with open(flat, "w") as handle:
            json.dump({"artifact": "fleet-filter-gateway", "kind": "native",
                       "source_sha256": SOURCE_NOW, "binary_sha256": BINARY_SHA}, handle)
        check(ops_watch._recorded_gateway_fingerprint(work) == SOURCE_NOW,
              "a top-level artifact JSON is read for its source_sha256 (the flat build-script shape)")
        check(ops_watch._recorded_gateway_binary_hash(work) == BINARY_SHA,
              "the same flat record is read for its binary_sha256")

        newer = os.path.join(work, "fleet-filter-gateway-native-bbbbbbbbbbbb-20261201T000000Z.json")
        with open(newer, "w") as handle:
            json.dump({"source_sha256": RECORDED, "binary_sha256": "cc" * 32}, handle)
        stamp(newer, 4000000.0)
        stamp(flat, 3000000.0)
        check(ops_watch._recorded_gateway_fingerprint(work) == RECORDED,
              "the newer flat record wins over the older one")
        check(ops_watch._recorded_gateway_binary_hash(work) == "cc" * 32,
              "the newer flat record's binary hash wins too")

        directory = os.path.join(work, "fleet-filter-gateway-0.1.0-bbbbbbb")
        os.makedirs(directory)
        write_record(directory, "record.json", {"fingerprint": "dir" * 21 + "x"})
        stamp(directory, 5000000.0)
        check(ops_watch._recorded_gateway_fingerprint(work) == "dir" * 21 + "x",
              "a per-build directory and a flat record are ranked by mtime, not by shape")
    finally:
        shutil.rmtree(work, ignore_errors=True)


def test_installed_binary_hash():
    """The recorded binary_sha256 is compared against the file it names - it used to be written never read."""
    work = tempfile.mkdtemp(prefix="ops-watch-binary.")
    try:
        binary = os.path.join(work, "fleet-filter-gateway")
        with open(binary, "wb") as handle:
            handle.write(BINARY_BYTES)
        check(ops_watch._file_sha256(binary) == BINARY_SHA, "_file_sha256 hashes the file it names")
        check(ops_watch._file_sha256(os.path.join(work, "missing")) is None,
              "an unreadable binary hashes to None instead of raising")
        check(ops_watch.binary_hash_findings(BINARY_SHA, BINARY_SHA) == [],
              "an installed binary matching its record is not a finding")
        swapped = ops_watch.binary_hash_findings("cc" * 32, BINARY_SHA)
        check(len(swapped) == 1 and "cc" in swapped[0] and BINARY_SHA[:8] in swapped[0],
              "a swapped binary is one finding naming both the installed and the recorded hash")
        check(ops_watch.binary_hash_findings(BINARY_SHA, None) == [],
              "a record with no binary_sha256 is nothing to compare, not a mismatch")
        unreadable = ops_watch.binary_hash_findings(None, BINARY_SHA)
        check(len(unreadable) == 1 and "cannot be read" in unreadable[0],
              "a recorded binary that cannot be read is a finding, not a pass")

        records = tempfile.mkdtemp(prefix="ops-watch-binary-records.")
        try:
            write_record(records, "fleet-filter-gateway-native-cccc.json",
                         {"source_sha256": SOURCE_NOW, "binary_sha256": BINARY_SHA})
            saved_binary, saved_source = ops_watch.GATEWAY_BINARY, ops_watch._current_gateway_fingerprint
            ops_watch._current_gateway_fingerprint = lambda: (SOURCE_NOW, None)
            try:
                ops_watch.GATEWAY_BINARY = os.path.join(work, "not-installed")
                check(ops_watch.check_gateway_binary(artifacts_dir=records) == [],
                      "nothing installed means nothing to verify, even with a record present")
                ops_watch.GATEWAY_BINARY = binary
                check(ops_watch.check_gateway_binary(artifacts_dir=records) == [],
                      "the installed binary matching source and record is clean")
                with open(binary, "ab") as handle:
                    handle.write(b"edited after it was recorded\n")
                mismatch = ops_watch.check_gateway_binary(artifacts_dir=records)
                check(len(mismatch) == 1 and "artifact record says" in mismatch[0],
                      "a binary edited after being recorded is reported once, by the check itself")
            finally:
                ops_watch.GATEWAY_BINARY = saved_binary
                ops_watch._current_gateway_fingerprint = saved_source
        finally:
            shutil.rmtree(records, ignore_errors=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    test_comparison()
    test_recorded_fingerprint()
    test_flat_record_shape()
    test_installed_binary_hash()
    print("test_ops_watch_gateway.py: %d passed, %d failed" % (PASS, FAIL))
    sys.exit(1 if FAIL else 0)
